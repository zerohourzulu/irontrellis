import { SetOperations } from "./set-operations.ts";
import {EVENT_TYPE_CODES} from './types.ts';
import {OVERRIDE_HISTORY_PATHS} from './events.ts';
import { windowsInoExact } from "./platform.ts";
import {SelectorIndex} from './selector-index.ts';
import {PlannedRootTable} from './planned-root-table.ts';
import {dedicatedBuffer,dedicatedDigest,storeOf,serializedBuffer,withSlots,stagingBuffer} from './staging-buffer.ts';
import {FileForeignMembership,bindForeignMembership,foreignEntityKeys} from './foreign-credential-index.ts';
import {EngineError} from './errors.ts';
import {serialize,deserialize} from 'node:v8';
import {EvidencePositionBacking} from './evidence-position-backing.ts';
import {SetOverlay} from './fork-shadow.ts';
import {PagedAnchorList} from './paged-anchor-list.ts';
import {SourceIntentIndex} from './source-intent-index.ts';
import {LogicalCounts,CounterTier} from './counter-tier.ts';
import {jsonByteLength,writeJsonBytes,writeJsonPacket} from './json-packet.ts';
import {PendingLogicalMap} from './pending-logical-map.ts';
import {ResidentRows,residentArena} from './resident-rows.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
import {CAPACITY_LIFECYCLE_TYPES,capacityQuotaValues} from "./capacity-record-values.ts";
/** Isolated REAL transition integration. Selected entity values are cold-backed; other State remains ordinary. */
import {rmdirSync,lstatSync} from "node:fs";
// All files under an owned replay parent share its first-spill discovery.
import {newWorkParent,releaseWorkParent} from "./s1/work-file-recovery.ts";
import { createHash, randomFillSync } from "node:crypto";
import { LEDGER as LEDGER_SEAMS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import type {WorkHooks} from "./s1/work-file.ts";
import {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
import { EntityAdapters, type AdapterCell, type Kind as FiveKind, type AdapterFrame } from "./five-entity-adapters.ts";
import { fivePorts } from "./five-runtime-ports.ts";
import {deriveNonce,deriveDuty,deriveObligation,deriveReceipt,deriveSuccession, type EntityContext} from "./entity-hydration-extended.ts";
import {IndexedEventBacking} from "./indexed-event-backing.ts";
import {HeldEventBacking,HELD_EVENT_CACHE_ENTRIES,type EventPayloadBacking} from "./held-event-backing.ts";
import type {Identity} from "./s1/foundation.ts";
import { CanonicalRecordView, CanonicalStamps, EventRecordTable, FileUndoBacking } from "./canonical-record-backing.ts";
import {PackedShadowHashes} from "./packed-shadow-hashes.ts";
import {IndexedShadowEvents} from "./indexed-shadow-events.ts";
import {PagedLogicalRows} from "./paged-logical-rows.ts";
import {AdmissionFactIndex} from "./admission-fact-index.ts";
import {KnownRootMemo} from "./known-root-memo.ts";
import {PeriodSelector} from "./period-selector.ts";
import {CompactSortedKeys} from "./compact-sorted-keys.ts";
import { EntityFrame } from "./entity-frame.ts";
import { hydrateIntent, deriveUsage, deriveBudgetUsage } from "./entity-hydration.ts";
import { canonicalBodyBytes, positionKey, recordKey } from "./state-records.ts";
import { hashCanonical } from "./hash.ts";
import { captureValue } from "./canonical.ts";
import { isFormat2, hashAlgorithmOf } from "./events.ts";
import { invertTranscription } from "./transcription.ts";
import { createBudgetUsageRangeView, budgetPeriodRangeRows } from "./budget-period-range.ts";
import { BackingVersion, CompositeBackingVersion, optionalBackingVersion, moveBackingEpoch } from "./backing-version.ts";
import { admissionBudgetFactsKey, type BudgetUsageRecord } from "./budgets.ts";
import { CompactRecordStore } from "./s1/compact-record-store.ts";
import { CompactOrderIndex } from "./s1/compact-order-index.ts";
import { WorkFile } from "./s1/work-file.ts";
import { bindEntityFacts, boundedFacts, type Fact } from "./entity-facts.ts";
import type { MutableReplayState } from "./state.ts";
import type { CanonicalEvent, ContentHash, EventType, HistoryFormat, HistoryHead, IntentDeclarationRecord, IntentAdmissionRecord, NonceRecord, NonceReservation, UsageCounter } from "./types.ts";

const storedRoutes=Object.freeze({counterparties:"counterparty",refusals:"refusal",rateCountBatches:"rateCountBatch",overrideDispositions:"overrideDisposition",admissionLapses:"admissionLapse",relays:"relay",effects:"effect"} as const);
type StoredKind=(typeof storedRoutes)[keyof typeof storedRoutes];
const storedKinds=new Set<string>(Object.values(storedRoutes));
type Kind = "intent" | "nonce" | "usage" | "budgetUsage" | "duty" | "obligation" | "observation" | "reconciliation-cursor" | "receipt" | "succession" | StoredKind;
type Slot = "declaration" | "declarationPosition" | "admission" | "consumption" | "outcomes" | "observations" | "outcomeRefs" | "nonce" | "value" | "dutyReviews" | "dutyPolicy" | "dutyDispositions" | "obligationRefs" | "successionRefs" | "capacityTypes" | "capacitySource" | "capacityQuota";
type Cell = { kind: Kind; key: string; slots: Partial<Record<Slot, unknown>> };
type Rec = Readonly<Record<string, unknown>>;
import { runtimes } from "./entity-runtime-registry.ts";
const views = new WeakSet<object>();
type EntityValueReader=(key:unknown,project:(value:unknown)=>unknown)=>unknown;
const valueReaders=new WeakMap<object,EntityValueReader>();
/** Private readonly projection port, not State/Facts admission or a caller truth flag. */
export function registerEntityValueReader(map:object,reader:EntityValueReader):void{valueReaders.set(map,reader);}
export function withEntityMapValue<K,V,R>(map:ReadonlyMap<K,V>,key:K,project:(value:V|undefined)=>R):R{
 const reader=valueReaders.get(map);return reader===undefined?project(map.get(key)):reader(key,project as unknown as (value:unknown)=>unknown) as R;
}
const fiveViews=new WeakMap<object,{runtime:EntityRuntime;field:string}>();
const isFive=(kind:string):kind is FiveKind=>["principal","agent","role","tenure","session"].includes(kind);
type RuntimeCell=Cell|AdapterCell;
const require = (ok: unknown, code: string): void => { if (!ok) throw new Error(code); };
const nonceIndex = (actor: string) => JSON.stringify(["nonce", actor]);
const keyOf = (kind: Kind, key: string) => JSON.stringify([kind, key]);


/** A resident logical row's record: [first-set sequence f64][bytes of the name's JSON text u32][the lookup key, the JSON text
 * of [name, key]] (the record's row, generation and length were checked against the directory by the resident tier). */
const logicalRecord=(raw:Buffer):readonly[string,string,number]=>{
  const value:unknown=JSON.parse(raw.toString("utf8",12)),sequence=raw.readDoubleLE(0);
  require(Array.isArray(value)&&value.length===2&&typeof value[0]==="string"&&typeof value[1]==="string"&&Number.isSafeInteger(sequence)&&sequence>=0,"LOGICAL_INDEX_ENVELOPE");
  const [name,key]=value as [string,string];return [name,key,sequence];
};
const logicalPacket=(file:WorkFile,rows:PagedLogicalRows,row:number)=>{
  const descriptor=rows.get(row);require(descriptor!==undefined,"LOGICAL_INDEX_ROW_MISSING");
  const raw=file.read(descriptor!.offset,descriptor!.bytes);require(createHash("sha256").update(raw).digest("hex")===descriptor!.sha256,"LOGICAL_INDEX_CHECKSUM");
  const value:unknown=JSON.parse(raw.toString("utf8"));
  require(Array.isArray(value)&&value.length===3&&typeof value[0]==="string"&&typeof value[1]==="string"&&value[2]===descriptor!.sequence,"LOGICAL_INDEX_ENVELOPE");
  return {raw,descriptor:descriptor!,value:value as readonly[string,string,number]};
};


/** The order key of a stage-3A logical index: the namespace's tag (the first three bytes of SHA-256 over this index's
 * random salt and the namespace's JSON text), then the first-set sequence as five big-endian bytes, saturated at 2^40 - 1,
 * then the full sequence as eight big-endian bytes. The order pages hold the first eight bytes. A sequence is given to one
 * row only, so two rows with the same unsaturated prefix are the same row and their order is decided in memory; at
 * saturation the checked row decides by its full sequence. Namespaces whose tags collide share one run of the order, so an
 * enumeration authenticates every row of that run and compares its namespace in full. The salt comes from the CSPRNG for
 * each index and stays in this object: no output, report, readout or error carries it. */
const ORDER_SATURATED = 2 ** 40 - 1;
class LogicalOrderKey {
  readonly #salt: Uint8Array;
  readonly #saltSlot: ReturnType<OwnerMemoryLedger["operandSlot"]>;
  readonly #ledger: OwnerMemoryLedger;
  constructor(ledger:OwnerMemoryLedger) {
    this.#ledger = ledger;
    this.#saltSlot = ledger.operandSlot("logical order salt", 16);
    const drawn = randomFillSync(this.#saltSlot.reserve(16));
    // test seam (inert when published): a test may see the drawn salt, or fix the salt for literal and collision tests.
    const seam = ownSeam(LEDGER_SEAMS, "orderKeySalt");
    const fixed = typeof seam === "function" ? seam(Uint8Array.from(drawn)) : undefined;
    if(fixed instanceof Uint8Array && fixed.byteLength===16)for(let i=0;i<16;i++)drawn[i]=fixed[i]!;
    this.#salt = drawn;
  }
  close(): void { this.#saltSlot.close(); }
  tag(name: string): Buffer { return dedicatedDigest(createHash("sha256").update(this.#salt).update(JSON.stringify(name))).subarray(0, 3); }
  /** The same tag from the name's JSON text as UTF-8 bytes (a resident record holds them). */
  tagOfJson(json: Uint8Array): Buffer { return dedicatedDigest(createHash("sha256").update(this.#salt).update(json)).subarray(0, 3); }
  key(tag: Uint8Array, sequence: number): Buffer {
    const key = dedicatedBuffer(16);
    return this.#ledger.withScratch("", [storeOf(tag), key], () => {
      key.set(tag);
      key.writeUIntBE(Math.min(sequence, ORDER_SATURATED), 3, 5);
      key.writeUInt32BE(Math.floor(sequence / 0x100000000), 8);
      key.writeUInt32BE(sequence >>> 0, 12);
      return key;
    }, "buffers");
  }
  static saturated(key: Buffer): boolean { return key.readUIntBE(3, 5) === ORDER_SATURATED; }
}

/** Global compact membership/order indexes, never an actor-wide member Map or entity values.
 * Full key envelopes live in the private descriptor file; resident row descriptors/pages are counted.
 * Synchronous key compaction counts current plus scratch buffer capacity; final JS allocation widths remain unqualified.
 */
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
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its backing index). */
 *workFiles():IterableIterator<WorkFile>{yield* this.backing.workFiles();}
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
const v2=this.rows.memoryBackingVersion+(this.#resident?.memoryBackingVersion??0);
const v3=this.counts.backing.memoryBackingVersion;
const v4=this.pending.memoryBackingVersion;
if(this.allocationObject0!==this.lookup||this.allocationVersion0!==v0||this.allocationObject1!==this.order||this.allocationVersion1!==v1||this.allocationObject2!==this.rows||this.allocationVersion2!==v2||this.allocationObject3!==this.counts.backing||this.allocationVersion3!==v3||this.allocationObject4!==this.pending.backingIdentity||this.allocationVersion4!==v4){this.allocationObject0=this.lookup;this.allocationVersion0=v0;this.allocationObject1=this.order;this.allocationVersion1=v1;this.allocationObject2=this.rows;this.allocationVersion2=v2;this.allocationObject3=this.counts.backing;this.allocationVersion3=v3;this.allocationObject4=this.pending.backingIdentity;this.allocationVersion4=v4;this.allocationEpoch++;}return this.allocationEpoch;
}

  
 
 
/** 3A fix (Coordinator ruling 3; same pattern as H5): on a stage-3A ledger a partly built index closes what it already
 * acquired (its counts index, its rows file, its key file), in reverse order; the construction error stays primary, close
 * errors attached (LOGICAL_INDEX_CONSTRUCTION_FAILED). Other ledgers: unchanged (ruling D7). */
constructor( ledger:OwnerMemoryLedger, tempParent:string){this.ledger=ledger;this.tempParent=tempParent;this.file=new WorkFile({tempParent,memoryLedger:ledger});const stage3A=ledger?.stage3A===true;
  // stage-3A: rows resident in the owner's arena, ordered by the salted key; with a zero arena, the physical path and the
  // head comparator for every row.
  // stage-3A: ascending inserts at the end of the order fill its last page (right-edge fill).
  if(stage3A)this.order=new CompactOrderIndex(8,{rightEdgeFill:true,reserveByEntries:true});
  const arena=stage3A?residentArena(ledger):undefined;if(stage3A){this.#keySlot=ledger.operandSlot('logical lookup',0);}this.#orderKey=arena!==undefined?new LogicalOrderKey(ledger):undefined;this.#resident=arena!==undefined?new ResidentRows(arena,'LOGICAL_INDEX_CHECKSUM',undefined,{tempParent,ledger}):undefined;
  try{this.file.setDependencyLiveBytes(0);this.rows=new PagedLogicalRows(tempParent,ledger);this.lookup=new SelectorIndex(undefined,ledger);this.counts=stage3A?new CounterTier(tempParent,ledger):new LogicalCounts(tempParent,ledger);this.pending=stage3A?new PendingLogicalMap(tempParent,ledger):new PendingLogicalRows(tempParent,ledger);}
  catch(error){if(!stage3A)throw error;const cleanup:unknown[]=[];for(const release of [()=>this.#keySlot?.close(),()=>this.#orderKey?.close(),()=>this.lookup.close(),()=>(this.counts as LogicalCounts|CounterTier|undefined)?.close(),()=>(this.rows as PagedLogicalRows|undefined)?.close(),()=>this.file.close()])try{release();}catch(e){cleanup.push(e);}throwWithCleanup(error,cleanup,'LOGICAL_INDEX_CONSTRUCTION_FAILED');}}
  lookup = new SelectorIndex(); order = new CompactOrderIndex(8);
  file:WorkFile;
  rows:PagedLogicalRows;
  readonly compactionHooks:WorkHooks={};
  liveBytes=0;priorKeyFileReads=0;compactionAttempts=0;compactions=0;publishedCompactions=0;failedCompactions=0;
  lastCompaction:Readonly<Record<string,number|boolean>>|undefined;
  readonly free: number[] = []; readonly counts:LogicalCounts|CounterTier; // Includes dynamically named actor namespaces (stage-3A ledgers: the table in front of the index).
  readonly pending:PendingLogicalRows|PendingLogicalMap; // Authenticated event packets, not a resident population (3A: a bounded map on stage-3A ledgers).
  readonly deltas = new Map<string, number>();
  open = false;
  sequence = 0; version = 0;
  readonly encodedLookup = (name: string, key: string) => Buffer.from(JSON.stringify([name, key]));
  readonly encodedOrder = (name: string, sequence: number) => Buffer.from(`${JSON.stringify(name)}\0${String(sequence).padStart(16, "0")}`);
  read(row: number): readonly [string, string, number] {
    const resident=this.#resident;if(resident!==undefined&&resident.has(row))return resident.read(row,logicalRecord);
    return logicalPacket(this.file,this.rows,row).value;
  }
  /** Stage-3A with an arena: the committed rows held in memory (the packet the key file would hold); a row the arena cannot
   * take keeps the physical path (key file and descriptor pages), and row ids are then given here (#nextRow). */
  readonly #resident: ResidentRows | undefined;
  #nextRow = 0;
  /** For tests and receipts: the resident tier's census (undefined: none), and whether a row is held there. */
  residentCensus() { return this.#resident?.census(); }
  isResident(row: number) { return this.#resident?.has(row) === true; }
  /** Whether a resident row's record is in a spilled page (tests). */
  isSpilled(row: number) { return this.#resident?.isSpilled(row) === true; }
  readonly lookupCompare = (row: number, key: Buffer) => { const resident = this.#resident; if (resident !== undefined && resident.has(row)) return resident.read(row, b => Buffer.compare(b.subarray(12), key)); const [name, member] = this.read(row); return this.#withLookup(name,member,bytes=>Buffer.compare(bytes,key)); };
  readonly orderCompare = (row: number, key: Buffer) => { const [name, , sequence] = this.read(row); return Buffer.compare(this.encodedOrder(name, sequence), key); };
  /** Stage-3A ledgers: the salted order key (LogicalOrderKey); other ledgers keep the encoding above. */
  readonly #orderKey: LogicalOrderKey | undefined;
  /** Called only on an equal eight-byte prefix: unsaturated, that is the same row; saturated, the checked row's full key decides. */
  readonly keyedOrderCompare = (row: number, key: Buffer) => { if (!LogicalOrderKey.saturated(key)) return 0; const order = this.#orderKey!, resident = this.#resident;
    if (resident !== undefined && resident.has(row)) return resident.read(row, b => Buffer.compare(order.key(order.tagOfJson(b.subarray(13, 13 + b.readUInt32LE(8))), b.readDoubleLE(0)), key));
    const [name, , sequence] = this.read(row); return Buffer.compare(order.key(order.tag(name), sequence), key); };
  #orderOf(name: string, sequence: number): Buffer { const order = this.#orderKey; return order === undefined ? this.encodedOrder(name, sequence) : order.key(order.tag(name), sequence); }
  get #orderCompare() { return this.#orderKey === undefined ? this.orderCompare : this.keyedOrderCompare; }
  #keySlot:ReturnType<OwnerMemoryLedger['operandSlot']>|undefined;
  #lookupBusy=false;
  #lookupTextBytes=0;
  get activeLookupTextBytes() { return this.#lookupTextBytes; }
  #withLookup<T>(name:string,key:string,visit:(bytes:Buffer)=>T):T {
    if (!this.ledger?.stage3A) return visit(this.encodedLookup(name,key));
    const fields=[name,key], units=name.length+key.length;
    // Seven ASCII delimiters and at most six UTF-8 bytes per input UTF-16 unit.
    const bound=7+6*units;
    const text=2*bound<=this.ledger.stagingRoom()?JSON.stringify(fields):undefined;
    const length=text===undefined?jsonByteLength(fields):Buffer.byteLength(text);
    const encode=(target:Buffer)=>{
      if(text===undefined)writeJsonBytes(fields,target);
      else target.write(text,0,length,'utf8');
      return visit(target);
    };
    const previousText = this.#lookupTextBytes;
    this.#lookupTextBytes += 2 * (text?.length ?? 0);
    try {
      if (this.#lookupBusy || (this.ledger.inStableFrame && bound > this.#keySlot!.capacity)) {
        return withSlots(this.ledger, '', [length], 'buffers', ([buffer]) => encode(buffer!));
      }
      const slot = this.#keySlot!.reserve(bound);
      this.#lookupBusy = true;
      try { return encode(slot.subarray(0, length)); }
      finally { this.#lookupBusy = false; }
    } finally { this.#lookupTextBytes = previousText; }
  }
  committedRow(name:string,key:string) {
    return this.#withLookup(name,key,bytes=>this.lookup.find(bytes,this.lookupCompare));
  }
  committedHas(name: string, key: string) {
    return this.committedRow(name,key)!==undefined;
  }
  pendingRow(name:string,key:string) {
    return this.pending instanceof PendingLogicalMap ? this.pending.getFields(name,key) : this.pending.get(JSON.stringify([name,key]));
  }
  has(name: string, key: string) { return this.pendingRow(name,key)?.present ?? this.committedHas(name,key); }
  private get scanPendingDeltas() {
    return this.ledger.stage3A && this.ledger.stagingCap !== undefined;
  }
  pendingDelta(name?: string) {
    let delta = 0;
    if (this.scanPendingDeltas) {
      for (const row of this.pending.values()) if (name === undefined || row.name === name)
        delta += Number(row.present) - Number(row.wasPresent);
    } else if (name !== undefined) return this.deltas.get(name) ?? 0;
    else for (const value of this.deltas.values()) delta += value;
    return delta;
  }
  size(name: string) { return (this.counts.get(name) ?? 0) + this.pendingDelta(name); }
  private eventStart: {head:unknown;events:number;records:number}|undefined;
  begin() { require(!this.open, "LOGICAL_INDEX_PHASE"); this.open = true; }
  discard(changed=this.pending.size!==0) { this.ledger?.releaseBucket("logicalDelta");
    // 3A item 3: on a stage-3A ledger a failed retirement of the pending rows no longer skips the rest of the discard.
    if(this.ledger?.stage3A===true){let failed=false,first:unknown;try{this.pending.clear();}catch(error){failed=true;first=error;}this.deltas.clear(); this.open = false; if(changed)this.version++;if(failed)throw first;return;}
    this.pending.clear(); this.deltas.clear(); this.open = false; if(changed)this.version++; }
  *keys(name: string): IterableIterator<string> {
    if (this.#orderKey !== undefined) { yield* this.#keyedKeys(name, this.#orderKey); return; }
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
        if (sequence <= last || this.pendingRow(name,key)!==undefined) continue;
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
  /** keys() on the salted order: seek the namespace's tag strictly after the last yielded sequence and stop where the tag
   * ends (in memory). Every row met is authenticated and its namespace compared in full, so a tag collision is skipped,
   * never yielded; the rows read are those of the tag's run after the cursor. Then the pending rows, as above. */
  *#keyedKeys(name: string, order: LogicalOrderKey): IterableIterator<string> {
    let last = -1;
    const tag = order.tag(name), resident = this.#resident;
    // a resident row's namespace is compared in place (its JSON bytes in the record); its key is decoded only when kept.
    const member = (b: Buffer): readonly [string, number] | undefined => { const n = b.readUInt32LE(8); const spelling=b.toString('utf8',13,13+n);
      if(!this.ledger.withScratch(spelling,[],()=>JSON.parse(spelling)===name,'buffers'))return undefined; const sequence = b.readDoubleLE(0); return sequence <= last ? undefined : [(JSON.parse(b.toString("utf8", 12)) as [string, string])[1], sequence]; };
    for (;;) {
      const version = this.version; let restart = false;
      if (Number.isSafeInteger(last + 1)) for (const row of this.order.rowsFrom(order.key(tag, last + 1), this.keyedOrderCompare, true, tag)) {
        let key: string, sequence: number;
        if (resident !== undefined && resident.has(row)) { const kept = resident.read(row, member); if (kept === undefined) continue; [key, sequence] = kept; }
        else { const [owner, k, s] = this.read(row); if (owner !== name || s <= last) continue; key = k; sequence = s; }
        if (this.pendingRow(name,key)!==undefined) continue;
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
  /** The checked first-set sequence step, for a stage-3A owner's canonical membership (set() below keeps its own). */
  takeSequence(): number { require(Number.isSafeInteger(this.sequence + 1), "LOGICAL_INDEX_SEQUENCE_RANGE"); return this.sequence++; }
  set(name: string, key: string) {
    require(this.open, "LOGICAL_INDEX_PHASE");
    if(this.pending instanceof PendingLogicalMap){
      this.pending.prepareWrite(name,key);
      const old=this.pending.getFields(name,key);
      if(old?.present ?? this.committedHas(name,key))return;
      require(Number.isSafeInteger(this.sequence+1),"LOGICAL_INDEX_SEQUENCE_RANGE");
      // A remove/re-add moves to the first-set tail.
      if(old)this.pending.deleteFields(name,key);
      this.pending.setFields({name,key,present:true,wasPresent:old?.wasPresent??false,sequence:this.sequence++});
    }else{
      // The option-off file-backed index keeps its authenticated reads and sample schedule.
      if(this.has(name,key))return;
      require(Number.isSafeInteger(this.sequence+1),"LOGICAL_INDEX_SEQUENCE_RANGE");
      const encoded=JSON.stringify([name,key]),old=this.pending.get(encoded);
      this.pending.delete(encoded);
      this.pending.set(encoded,{name,key,present:true,wasPresent:old?.wasPresent??this.committedHas(name,key),sequence:this.sequence++});
    }
    if (!this.scanPendingDeltas) this.deltas.set(name, (this.deltas.get(name) ?? 0) + 1);
    this.version++;
  }
  putCommitted(name: string, key: string, sequence: number, pendingLookup?: string) {
    const resident = this.#resident;
    if (resident !== undefined) {
      const row = this.free.pop() ?? this.#nextRow++;
      require(row < 0x100000000, "LOGICAL_INDEX_ROW_RANGE");
      const fields = [name,key];
      // A resident map already owns its lookup. A spilled row carries only
      // its fields and flags. Encode those directly into the publication slot.
      const insert = () => {
        const length = 12 + (pendingLookup===undefined?jsonByteLength(fields):Buffer.byteLength(pendingLookup));
        const admitted = resident.mayAdmit(row, length) && length <= this.ledger.stagingRoom() && withSlots(this.ledger, '', [length], 'staging', (views) => {
          const record = views[0]!;
          record.writeDoubleLE(sequence, 0);
          if(pendingLookup===undefined)writeJsonBytes(fields,record,12);
          else record.write(pendingLookup,12,'utf8');
          // lookup is JSON.stringify([name,key]). Its first string starts at byte 13.
          let end = 14;
          while (record[end] !== 34) { if (record[end] === 92) end++; end++; }
          record.writeUInt32LE(end - 12, 8);
          if (!resident.admit(row, record)) return false;
          this.lookup.insert(record.subarray(12), row, this.lookupCompare);
          return true;
        });
        if (!admitted) {
          this.rows.appendVacantTo(row);
          this.#writeLogicalPacket(row, name, key, sequence);
          this.#withLookup(name,key,bytes=>this.lookup.insert(bytes,row,this.lookupCompare));
        }
      };
      insert();
      this.order.insert(this.#orderOf(name, sequence), row, this.#orderCompare);
      this.counts.set(name, (this.counts.get(name) ?? 0) + 1);
      return;
    }
    const row = this.free.pop() ?? this.rows.length;
    require(row < 0x100000000, "LOGICAL_INDEX_ROW_RANGE");
    this.#writeLogicalPacket(row, name, key, sequence);
    this.#withLookup(name,key,bytes=>this.lookup.insert(bytes,row,this.lookupCompare));
    this.order.insert(this.#orderOf(name, sequence), row, this.#orderCompare);
    this.counts.set(name, (this.counts.get(name) ?? 0) + 1);
  }
  #writeLogicalPacket(row: number, name: string, key: string, sequence: number) {
    const packet = writeJsonPacket(this.file, this.ledger, [name, key, sequence]);
    this.rows.set(row, {...packet, sequence});
    this.liveBytes += packet.bytes;
    this.file.setDependencyLiveBytes(this.liveBytes);
  }
  delete(name: string, key: string) {
    require(this.open, "LOGICAL_INDEX_PHASE");
    if(this.pending instanceof PendingLogicalMap){
      this.pending.prepareWrite(name,key);
      const old=this.pending.getFields(name,key);
      if(!(old?.present ?? this.committedHas(name,key)))return false;
      this.pending.setFields({name,key,present:false,wasPresent:old?.wasPresent??true,sequence:old?.sequence??-1});
    }else{
      if(!this.has(name,key))return false;
      const encoded=JSON.stringify([name,key]),old=this.pending.get(encoded);
      this.pending.set(encoded,{name,key,present:false,wasPresent:old?.wasPresent??true,sequence:old?.sequence??-1});
    }
    if (!this.scanPendingDeltas) this.deltas.set(name, (this.deltas.get(name) ?? 0) - 1);
    this.version++; return true;
  }
  deleteCommitted(name: string, key: string) {
    const row = this.#withLookup(name,key,bytes=>this.lookup.find(bytes,this.lookupCompare)); if (row === undefined) return false;
    const resident=this.#resident;if(resident!==undefined&&resident.has(row)){const sequence = resident.read(row, b => b.readDoubleLE(0));
      require(this.#withLookup(name,key,bytes=>this.lookup.delete(bytes,this.lookupCompare)) === row && this.order.delete(this.#orderOf(name, sequence), this.#orderCompare) === row, "LOGICAL_INDEX_DELETE");
      resident.delete(row);this.free.push(row);const remaining = (this.counts.get(name) ?? 0) - 1;
      if (remaining === 0) this.counts.delete(name); else this.counts.set(name, remaining);
      return true;}
    const [, , sequence] = this.read(row),descriptor=this.rows.get(row)!;
    require(this.#withLookup(name,key,bytes=>this.lookup.delete(bytes,this.lookupCompare)) === row && this.order.delete(this.#orderOf(name, sequence), this.#orderCompare) === row, "LOGICAL_INDEX_DELETE");
    this.rows.delete(row);this.liveBytes-=descriptor.bytes;this.file.setDependencyLiveBytes(this.liveBytes); this.free.push(row); const remaining = (this.counts.get(name) ?? 0) - 1;
    if (remaining === 0) this.counts.delete(name); else this.counts.set(name, remaining);
    return true;
  }
  commit() {
    require(this.open, "LOGICAL_INDEX_PHASE");
    // Private one-owner publication: failures can leave partial index IO, poison the owner and never accept that event.
    const changed = this.pending.size !== 0;
    const remove = (row: PendingLogicalRow) => require(this.deleteCommitted(row.name, row.key), "LOGICAL_INDEX_COMMIT_DELETE");
    const publish = (row: PendingLogicalRow, encoded?: string) => { if (row.present) this.putCommitted(row.name, row.key, row.sequence, encoded); };
    if (this.pending instanceof PendingLogicalMap) this.pending.publish(remove,publish);
    else {
      for (const row of this.pending.values()) if (row.wasPresent) remove(row);
      for (const row of this.pending.values()) publish(row);
    }
    this.discard(changed);
  }
  get entries() { return this.lookup.size + this.pendingDelta(); }
  maybeCompact(){if(this.file.length-this.liveBytes>=65536&&this.file.length-this.liveBytes>=this.liveBytes)this.compact();}
  compact(){
    require(!this.open&&this.pending.size===0,"LOGICAL_INDEX_COMPACTION_PHASE");this.compactionAttempts++;
    const oldFile=this.file,oldRows=this.rows,oldLookup=this.lookup,oldOrder=this.order;
    // Preserve the actual caller's parent/options/counters; only explicit scratch hooks may override them.
    const file=new WorkFile({...oldFile.hooks,...this.compactionHooks}),rows=new PagedLogicalRows(this.tempParent,this.ledger);
    // Keep row identities and both trees. Only authenticated packet offsets change.
    file.setDependencyLiveBytes(0);
    let published=false,error:unknown,failed=false,seen=0,bytes=0,peakPacket=0,peakBuffers=oldRows.allocatedBytes+oldLookup.allocatedBytes+oldOrder.allocatedBytes;const stage3A=this.ledger?.stage3A===true;
    const operation=()=>{
    try{
      for(let oldRow=0;oldRow<oldRows.length;oldRow++){
        if(oldRows.get(oldRow)===undefined){require(rows.appendVacant()===oldRow,"LOGICAL_INDEX_VACANT_ROW");continue;}
        const packet=logicalPacket(oldFile,oldRows,oldRow),[name,key,sequence]=packet.value;peakPacket=Math.max(peakPacket,packet.raw.length);
        const append=()=>{rows.set(oldRow,{offset:file.append(packet.raw),bytes:packet.raw.length,sha256:packet.descriptor.sha256,sequence});
        seen++;bytes+=packet.raw.length;file.setDependencyLiveBytes(bytes);};if(this.ledger)this.ledger.withScratch("",[packet.raw],append, 'buffers');else append();
        peakBuffers=Math.max(peakBuffers,oldRows.allocatedBytes+oldLookup.allocatedBytes+oldOrder.allocatedBytes+rows.allocatedBytes);
      }
      // resident rows (stage-3A) are not in these files: their ids are vacant here and they stay where they are.
      const held=this.#resident?.count??0;
      require(seen+held===oldLookup.size&&seen===oldRows.activeCount&&rows.activeCount===seen&&rows.length===oldRows.length&&oldOrder.size===seen+held&&bytes===this.liveBytes,"LOGICAL_INDEX_COMPACTION_BINDING");
      // the old files are verified (one RETIRE) before the switch; a failure keeps them here and closes the candidate.
      WorkFile.retireAll([oldFile,oldRows.file]);
      this.priorKeyFileReads+=oldFile.reads;this.file=file;this.rows=rows;moveBackingEpoch();this.version++;published=true;this.publishedCompactions++;
      // Review 3A-02 finding 3: on a stage-3A ledger, after the transfer both old components get their own close attempt
      // (the first error primary, the next attached) and a thrown value is kept by a presence bit. Other ledgers: unchanged.
      if(stage3A){const closes:unknown[]=[];for(const release of [()=>oldRows.close(),()=>oldFile.close()])try{release();}catch(e){closes.push(e);}
        if(closes.length!==0){failed=true;try{throwWithCleanup(closes[0],closes.slice(1),"LOGICAL_COMPACTION_OLD_CLOSE_FAILED");}catch(thrown){error=thrown;}}
        else{this.compactions++;this.ledger.recordWorkFileCompaction();}}
      else{oldRows.close();oldFile.close();this.compactions++;this.ledger.recordWorkFileCompaction();}
    }catch(primary){failed=true;error=primary;}
    if(!published){
      this.priorKeyFileReads+=file.reads;
      if(stage3A){const more:unknown[]=[];for(const release of [()=>file.close(),()=>rows.close()])try{release();}catch(e){more.push(e);}if(more.length!==0){if(failed){try{throwWithCleanup(error,more,"LOGICAL_COMPACTION_AND_CLOSE_FAILED");}catch(thrown){error=thrown;}}else{failed=true;error=more[0];}}}
      else{try{file.close();}catch(secondary){error=error===undefined?secondary:new AggregateError([error,secondary],"LOGICAL_COMPACTION_AND_CLOSE_FAILED");}
      rows.close();}
    }
    this.lastCompaction=Object.freeze({oldFileBytes:oldFile.length,newFileBytes:file.length,livePacketBytes:bytes,streamedPackets:seen,packetBytesPeak:peakPacket,oldPlusNewBufferBytesPeak:peakBuffers,published,complete:stage3A?!failed:error===undefined,newDescriptorAllocatedBytesAfterScope:rows.allocatedBytes});
    if(stage3A?failed:error!==undefined){this.failedCompactions++;throw error;}
    };
    const buffers=function*(){yield*oldRows.buffers();yield*oldLookup.privateMemoryBuffers();yield*oldOrder.privateMemoryBuffers();yield*rows.buffers();};
    if(this.ledger)this.ledger.withProvider(buffers,operation, 'tables');else operation();
  }
  metrics() { return { entries: this.entries, committedEntries: this.lookup.size, eventStagedMarks: this.pending.size, ownCounters: this.counts.size, allocatedPageBytes: this.lookup.allocatedBytes + this.order.allocatedBytes, descriptorHighwater: this.rows.length, descriptorAllocatedBytes:this.rows.allocatedBytes, descriptorActiveRows:this.rows.activeCount, keyFileBytes: this.file.length,keyFileLiveBytes:this.liveBytes,keyFileObsoleteBytes:this.file.length-this.liveBytes, keyFileReads:this.priorKeyFileReads+this.file.reads,compactionAttempts:this.compactionAttempts,compactions:this.compactions,publishedCompactions:this.publishedCompactions,failedCompactions:this.failedCompactions }; }
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its key file, descriptor rows, counts and pending rows; a compaction candidate lives only inside one synchronous compaction). */
  *workFiles():IterableIterator<WorkFile>{yield this.file;yield* this.rows.workFiles();if(this.#resident!==undefined)yield* this.#resident.workFiles();yield* this.counts.workFiles();yield* this.pending.workFiles();}
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.lookup.privateMemoryBuffers();yield* this.order.privateMemoryBuffers();yield* this.rows.buffers();if(this.#resident!==undefined)yield* this.#resident.buffers();yield* this.counts.backing.privateMemoryBuffers();yield* this.pending.privateMemoryBuffers();}
  readonly #partVersions=[new CompositeBackingVersion(),new CompositeBackingVersion(),new CompositeBackingVersion(),new CompositeBackingVersion(),new CompositeBackingVersion()] as const;
  /** Stage 1 (DESIGN-01 S1 item 3): the same buffers as privateMemoryBuffers, as five ledger providers with exact
   * counters over each part's identity (compaction swaps lookup, order and rows) and version. The pending rows
   * change every event; the committed pages no longer have to be walked with them. */
  memoryProviders(){const owner=this,v=this.#partVersions;return [
   ['logicalLookup',function*(){yield* owner.lookup.privateMemoryBuffers();},()=>v[0].read([owner.lookup,owner.lookup.memoryBackingVersion])],
   ['logicalOrder',function*(){yield* owner.order.privateMemoryBuffers();},()=>v[1].read([owner.order,owner.order.memoryBackingVersion])],
   ['logicalRows',function*(){yield* owner.rows.buffers();if(owner.#resident!==undefined)yield* owner.#resident.buffers();},()=>{const resident=owner.#resident;return resident===undefined?v[2].read([owner.rows,owner.rows.memoryBackingVersion]):v[2].read([owner.rows,owner.rows.memoryBackingVersion,resident,resident.memoryBackingVersion]);}],
   ['logicalCounts',function*(){yield* owner.counts.backing.privateMemoryBuffers();},()=>v[3].read([owner.counts.backing,owner.counts.backing.memoryBackingVersion])],
   ['logicalPending',function*(){yield* owner.pending.privateMemoryBuffers();},()=>v[4].read([owner.pending.backingIdentity,owner.pending.memoryBackingVersion])],
  ] as const;}
  /** 3A R14 (Astra 20261118T112348Z): on a stage-3A ledger every independent release runs in its own attempt, in today's
   * order, also after an earlier failure (so the pending spill is retired once); the first error stays primary, later ones
   * are attached in order, and the owner's ledger is marked failed. Other ledgers close exactly as before (ruling D7). */
  close() {if(this.ledger?.stage3A===true){const errors:unknown[]=[];for(const release of [()=>this.file.close(),()=>this.#keySlot?.close(),()=>this.#orderKey?.close(),()=>this.lookup.close(),()=>this.order.clear(),()=>this.rows.close(),()=>this.#resident?.close(),()=>{this.free.length=0;},()=>this.counts.close(),()=>{if(this.pending.size===0)this.version++;},()=>this.discard(),()=>this.pending.close()])try{release();}catch(e){errors.push(e);}if(errors.length!==0){this.ledger.poison();throwWithCleanup(errors[0],errors.slice(1),'LOGICAL_INDEX_CLOSE_FAILED');}return;}try{this.file.close();}finally{this.lookup.close();this.order.clear();this.rows.close();this.free.length=0;this.counts.close();if(this.pending.size===0)this.version++;try{this.discard();}finally{this.pending.close();}}}
}

/** Private structural method surface, not a native Map/subclass or an intrinsic-brand promise. */
class IndexedRelaySet extends SetOperations<string> implements Set<string> {
readonly runtime: EntityRuntime;
readonly name: string;

 readonly [Symbol.toStringTag]="Set";
 
 
 
constructor( runtime:EntityRuntime, name:string){super();this.runtime=runtime;this.name=name;}
 get size(){this.runtime.assertReadableMetadata();return this.runtime.index.size(this.name);}
 has(key:string){this.runtime.assertReadableMetadata();return this.runtime.index.has(this.name,key);}
 add(key:string):this{this.runtime.assertOpen();this.runtime.index.set(this.name,key);return this;}
 delete(key:string){this.runtime.assertOpen();return this.runtime.index.delete(this.name,key);}
 clear(){this.runtime.assertOpen();for(const key of this.values())this.delete(key);}
 *values():SetIterator<string>{this.runtime.assertReadableMetadata();yield* this.runtime.index.keys(this.name);}
 keys(){return this.values();}
 *entries():SetIterator<[string,string]>{for(const key of this.values())yield [key,key];}
 [Symbol.iterator](){return this.values();}
 forEach(fn:(v:string,k:string,set:Set<string>)=>void,thisArg?:unknown){for(const key of this.values())fn.call(thisArg,key,key,this);}
}
export function forkIndexedRelaySet(value:unknown):Set<string>|undefined {return value instanceof IndexedRelaySet?new SetOverlay(value) as unknown as Set<string>:undefined;}
class EntityMap<V> {
  readonly [Symbol.toStringTag] = "EntityMapAccess";
  readonly runtime: EntityRuntime; readonly name: string; readonly kind: Kind; readonly slot: Slot; readonly iterable: boolean;
  constructor(runtime: EntityRuntime, name: string, kind: Kind, slot: Slot, iterable = true) {
    this.runtime = runtime; this.name = name; this.kind = kind; this.slot = slot; this.iterable = iterable; views.add(this);
    registerEntityValueReader(this,(key,project)=>{const id=key as string;if(!this.has(id))return project(undefined);for(const cell of this.runtime.lease(this.kind,id))return project(cell.slots[this.slot]);return project(undefined);});
  }
  get size() { this.runtime.assertReadableMetadata(); return this.runtime.index.size(this.name); }
  has(key: string) { this.runtime.assertReadableMetadata(); return this.runtime.index.has(this.name, key); }
  get(key: string): V | undefined { return this.has(key) ? this.runtime.cell(this.kind, key)?.slots[this.slot] as V | undefined : undefined; }
  set(key: string, value: V): this { this.runtime.write(this.kind, key, this.slot, value); this.runtime.index.set(this.name, key); return this; }
  delete(key: string) { if (!this.has(key)) return false; const cell = this.runtime.cell(this.kind, key); require(cell !== undefined, "ENTITY_DELETE_MISSING"); delete cell!.slots[this.slot]; this.runtime.dirty.set(keyOf(this.kind, key), cell!); return this.runtime.index.delete(this.name, key); }
  clear() { for (const key of this.runtime.index.keys(this.name)) this.delete(key); }
  *entries(): MapIterator<[string, V]> {
    this.runtime.assertReadableMetadata();
    if (!this.iterable) throw new EngineError("READ_UNAVAILABLE","logical field does not support iteration",{reason:"PROJECTION_UNSUPPORTED",field:this.name==="usage"?"usageCounters":this.name});
    for (const key of this.runtime.index.keys(this.name)) {
      for (const cell of this.runtime.lease(this.kind, key)) yield [key, cell.slots[this.slot] as V];
    }
  }
  *keys(): MapIterator<string> { this.runtime.assertReadableMetadata();if(!this.iterable)throw new EngineError("READ_UNAVAILABLE","logical field does not support iteration",{reason:"PROJECTION_UNSUPPORTED",field:this.name==="usage"?"usageCounters":this.name});yield* this.runtime.index.keys(this.name); }
  *values(): MapIterator<V> { for (const [, value] of this.entries()) yield value; }
  [Symbol.iterator](): MapIterator<[string, V]> { return this.entries(); }
  forEach(callback: (value: V, key: string, map: Map<string, V>) => void, thisArg?: unknown): void { for (const [key, value] of this.entries()) callback.call(thisArg, value, key, this); }
}


/** Keep exact original mixed-reference membership/first-set order, but no persistent outcome
 * list in that key Map. Outcome/agent/role/tenure/obligation values come from existing event-pinned canonical cells.
 * Other reference families and ordinary rebuild remain resident, deliberately unchanged.
 */
const OUTCOME_REFS_MARKER:Rec=Object.freeze({});
const COVERAGE_PRESENT:Rec=Object.freeze({present:true});
/** Internal V8 packet format only; never part of canonical records or public payloads. */
type ReferencePacket = [number, Rec, number[]?];
class FileReferenceMetadata {
readonly runtime: EntityRuntime;

 readonly backing:SourceIntentIndex;
 
 
constructor( runtime:EntityRuntime){this.runtime=runtime;this.backing=new SourceIntentIndex(runtime.workParent,runtime.ledger,()=>runtime.assertReadableMetadata(),()=>runtime.assertReadableMetadata(),()=>{runtime.stopped=true;});runtime.ledger.registerCounted('referenceMetadata',()=>this.backing.privateMemoryBuffers(),()=>this.backing.memoryBackingVersion,"tables");}
 get size(){return this.backing.size;}has(key:string){return this.backing.has(key);}
 #packet(raw:string):ReferencePacket{
    if(!this.runtime.ledger.stage3A)return deserialize(Buffer.from(raw,'base64')) as ReferencePacket;
    const bytes=dedicatedBuffer(Buffer.byteLength(raw,'base64'));
    return this.runtime.ledger.withScratch('',[bytes],()=>{
      bytes.write(raw,0,bytes.length,'base64');return deserialize(bytes) as ReferencePacket;
    },'buffers');
 }
 get(key:string,pin=true):Rec|undefined{return this.runtime.readPinned('reference',key,()=>{const raw=this.backing.get(key);return raw===undefined?undefined:Object.freeze(this.#packet(raw)[1]);},pin);}
 position(key:string):number{const raw=this.backing.get(key);require(raw!==undefined,'REFERENCE_POSITION_MISSING');const packet=this.#packet(raw!);require(Number.isSafeInteger(packet[0])&&packet[0]>=0,'REFERENCE_POSITION_INVALID');return packet[0];}
 receiptPositions(intentId:string):readonly number[]{
   const raw=this.backing.get("intentReceipts\0"+intentId);
   return raw===undefined?[]:this.#packet(raw)[2]!;
 }
 set(key:string,value:Rec){
   let packet:ReferencePacket;
   if(key.startsWith("intentReceipts\0")){
     // The private third field indexes the same receipts as the public scalar count
     // (at most 16 per intent). Keep the first-set stamp and the logical value intact.
     const raw=this.backing.get(key), old=raw===undefined?undefined:this.#packet(raw);
     const positions=old?.[2]??[], current=this.runtime.state.events.length;
     require(value.count===positions.length+1,"RECEIPT_COUNT_BINDING");
     packet=[old?.[0]??current,value,[...positions,current]];
   }else{
     packet=[this.backing.has(key)?this.position(key):this.runtime.state.events.length,value];
   }
   const bytes=serializedBuffer(serialize(packet));
 const encode=()=>bytes.toString('base64');
 const raw=this.runtime.ledger.stage3A?this.runtime.ledger.withScratch('',[bytes],encode,'buffers'):encode();
 this.backing.set(key,raw);this.runtime.invalidateRead('reference',key);return this;}
 delete(key:string){this.runtime.invalidateRead('reference',key);return this.backing.delete(key);}clear(){for(const key of this.keys())this.runtime.invalidateRead('reference',key);this.backing.clear();}keys(){return this.backing.keys();}
 close(){this.backing.close();}
}
class OutcomeReferenceMap {
readonly runtime: EntityRuntime;

  readonly [Symbol.toStringTag]="CanonicalReferenceMapAccess";
  #metadata:FileReferenceMetadata;#outcomes=0;#entities=0;#obligations=0;#successions=0;
  
 
constructor( runtime:EntityRuntime,metadata:Map<string,Rec>){this.runtime=runtime;
    require(metadata.size===0,"OUTCOME_REFERENCE_BACKING_REQUIRES_EMPTY_STATE");
    this.#metadata=new FileReferenceMetadata(runtime);views.add(this);
  }
  #covered=0;#pendingCoverage:Array<Readonly<{key:string;position:number}>>=[];
  private coverage(key:string):Readonly<{position:number;bit:number}>|undefined{
    if(!key.startsWith('overrideCoverage\0'))return undefined;
    let pair:unknown;try{pair=JSON.parse(key.slice('overrideCoverage\0'.length));}catch{return undefined;}
    if(!Array.isArray(pair)||pair.length!==2||!pair.every(x=>typeof x==='string')||JSON.stringify(pair)!==key.slice('overrideCoverage\0'.length))return undefined;
    const [path,id]=pair as [string,string],position=this.runtime.state.eventPositionsById.get(id);if(position===undefined||position>=this.runtime.eventPayloads.table.length)return undefined;
    const typeCode=this.runtime.eventPayloads.table.typeCodeAt(position);
    const paths=Object.keys(OVERRIDE_HISTORY_PATHS).filter(path=>OVERRIDE_HISTORY_PATHS[path]!.some(type=>EVENT_TYPE_CODES.get(type as import("./types.ts").EventType)===typeCode));require(paths.length<=10,'COVERAGE_PATH_CAPACITY');const bit=paths.indexOf(path);return bit<0?undefined:{position,bit};
  }
  private covered(key:string):boolean{const row=this.coverage(key);return row!==undefined&&(this.runtime.eventPayloads.coverageMarksAt(row.position)&(1<<row.bit))!==0;}
  committedCoverage(){this.#pendingCoverage=[];}
  discardedCoverage(){this.#covered-=this.#pendingCoverage.length;this.#pendingCoverage=[];}
  private *coverageKeys():IterableIterator<Readonly<{key:string;position:number}>>{
    if(this.#covered===0)return;
    for(let position=0;position<this.runtime.eventPayloads.table.length;position++){
      if(this.runtime.eventPayloads.table.typeCodeAt(position)!==EVENT_TYPE_CODES.get('OVERRIDE_DISPOSITION_RECORDED'))continue;
      const data=this.runtime.eventPayloads.get(position)!.data as {path:string;coveredEventIds:readonly string[]};
      for(const id of data.coveredEventIds){const key='overrideCoverage\0'+JSON.stringify([data.path,id]);if(this.covered(key))yield {key,position};}
    }
    yield* this.#pendingCoverage;
  }
  target(key:string):Readonly<{kind:"intent"|"agent"|"role"|"tenure"|"obligation"|"succession";id:string}>|undefined{
    const at=key.indexOf("\0");if(at<0)return undefined;const kind=key.slice(0,at),id=key.slice(at+1);
    if(kind==="intentOutcomes")return {kind:"intent",id};
    if(kind==="obligation")return {kind:"obligation",id};
    if(kind==="succession")return {kind:"succession",id};
    if(kind==="agent"||kind==="role"||kind==="tenure")return {kind,id};
    return undefined;
  }
  get size(){this.runtime.assertReadableMetadata();return this.#metadata.size+this.#covered;}
  has(key:string){this.runtime.assertReadableMetadata();return key.startsWith('overrideCoverage\0')?this.covered(key):this.#metadata.has(key);}
  get(key:string):Rec|undefined{
    if(!this.has(key))return undefined;if(key.startsWith('overrideCoverage\0'))return COVERAGE_PRESENT;const target=this.target(key);
    if(target===undefined)return this.#metadata.get(key);
    const refs=target.kind==="intent"?this.runtime.cell("intent",target.id)?.slots.outcomeRefs:target.kind==="obligation"?this.runtime.cell("obligation",target.id)?.slots.obligationRefs:target.kind==="succession"?this.runtime.cell("succession",target.id)?.slots.successionRefs:this.runtime.five.getReferences(target.kind,target.id);
    require(refs!==undefined,"OUTCOME_REFERENCE_SOURCE_MISSING");return refs as Rec;
  }
  /** Dependencies/serialization observe staged cells without population pinning. */
  peek(key:string):Rec|undefined{
    if(!this.has(key))return undefined;if(key.startsWith('overrideCoverage\0'))return COVERAGE_PRESENT;const target=this.target(key);
    if(target===undefined)return this.#metadata.get(key);
    if(target.kind==="intent"||target.kind==="obligation"||target.kind==="succession")return this.get(key);
    const refs=this.runtime.five.peekReferences(target.kind,target.id);require(refs!==undefined,"ENTITY_REFERENCE_SOURCE_MISSING");return refs;
  }
  set(key:string,value:Rec):this{
    this.runtime.assertReadableMetadata();
    if(key.startsWith('overrideCoverage\0')){this.runtime.assertOpen();const row=this.coverage(key);require(row!==undefined&&value.present===true&&Object.keys(value).length===1,'COVERAGE_REFERENCE_INVALID');if(!this.covered(key)){require(this.#pendingCoverage.length<64,'COVERAGE_REFERENCE_LIMIT');this.runtime.eventPayloads.stageCoverageMark(row!.position,row!.bit);this.#covered++;this.#pendingCoverage.push({key,position:this.runtime.state.events.length});}return this;}
    const target=this.target(key);
    if(target!==undefined){
      if(target.kind==="intent")this.runtime.write("intent",target.id,"outcomeRefs",value);else if(target.kind==="obligation")this.runtime.write("obligation",target.id,"obligationRefs",value);else if(target.kind==="succession")this.runtime.write("succession",target.id,"successionRefs",value);else this.runtime.five.setReferences(target.kind,target.id,value);
      if(!this.#metadata.has(key)){if(target.kind==="intent")this.#outcomes++;else if(target.kind==="obligation")this.#obligations++;else if(target.kind==="succession")this.#successions++;else this.#entities++;}
      this.#metadata.set(key,OUTCOME_REFS_MARKER);
    }else this.#metadata.set(key,value);
    return this;
  }
  delete(key:string){this.runtime.assertReadableMetadata();if(key.startsWith('overrideCoverage\0'))throw new EngineError('READ_UNAVAILABLE','coverage deletion is not a replay operation',{reason:'PROJECTION_UNSUPPORTED',field:'recordRefs'});if(!this.#metadata.delete(key))return false;const target=this.target(key);if(target?.kind==="intent")this.#outcomes--;else if(target?.kind==="obligation")this.#obligations--;else if(target?.kind==="succession")this.#successions--;else if(target!==undefined)this.#entities--;return true;}
  clear(){this.runtime.assertReadableMetadata();require(this.#covered===0,'COVERAGE_CLEAR_UNSUPPORTED');this.#metadata.clear();this.#outcomes=0;this.#entities=0;this.#obligations=0;this.#successions=0;}
  *keys():MapIterator<string>{this.runtime.assertReadableMetadata();const covered=this.coverageKeys();let next=covered.next();try{for(const key of this.#metadata.keys()){const position=this.#metadata.position(key);while(!next.done&&next.value.position<position){yield next.value.key;next=covered.next();}yield key;}while(!next.done){yield next.value.key;next=covered.next();}}finally{covered.return?.();}}
  *entries():MapIterator<[string,Rec]>{
    this.runtime.assertReadableMetadata();
    for(const key of this.keys()){
      if(key.startsWith('overrideCoverage\0')){yield [key,COVERAGE_PRESENT];continue;}
      const target=this.target(key);
      if(target===undefined){yield[key,this.#metadata.get(key,false)!];continue;}
      if(target.kind!=="intent"&&target.kind!=="obligation"&&target.kind!=="succession"){for(const refs of this.runtime.five.referenceEntries(target.kind,target.id))yield[key,refs];continue;}
      let found=false;for(const cell of this.runtime.lease(target.kind,target.id)){const refs=target.kind==="intent"?cell.slots.outcomeRefs:target.kind==="obligation"?cell.slots.obligationRefs:cell.slots.successionRefs;require(refs!==undefined,"OUTCOME_REFERENCE_SOURCE_MISSING");found=true;yield[key,refs as Rec];}
      require(found,"OUTCOME_REFERENCE_SOURCE_MISSING");
    }
  }
  *values():MapIterator<Rec>{for(const[,value]of this.entries())yield value;}
  [Symbol.iterator]():MapIterator<[string,Rec]>{return this.entries();}
  forEach(callback:(value:Rec,key:string,map:Map<string,Rec>)=>void,thisArg?:unknown){for(const[key,value]of this.entries())callback.call(thisArg,value,key,this);}
  receiptPositions(intentId:string){this.runtime.assertReadableMetadata();return this.#metadata.receiptPositions(intentId);}
  workFileBacking(){this.runtime.assertReadableMetadata();return this.#metadata.backing;}
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its reference metadata index; no guard runs). */
  *workFiles():IterableIterator<WorkFile>{yield* this.#metadata.backing.workFiles();}
  metrics(){return {entries:this.#metadata.size,pagedOutcomeEntries:this.#outcomes,pagedEntityReferenceEntries:this.#entities,pagedObligationReferenceEntries:this.#obligations,pagedSuccessionReferenceEntries:this.#successions,residentOtherEntries:0,fileBackedOtherEntries:this.#metadata.size-this.#outcomes-this.#entities-this.#obligations-this.#successions,residentOutcomeListObjects:0,residentSelectedEntityReferenceObjects:0,originalKeyMapRetained:false,remainingMetadataFileBacked:true,sharesIntentCell:true,sameOwnerFrame:true};}
  close(){this.#pendingCoverage=[];this.#covered=0;this.#metadata.close();this.#outcomes=0;this.#entities=0;this.#obligations=0;this.#successions=0;}
}

class NonceMap {
readonly runtime: EntityRuntime;
readonly actor: string;

  readonly [Symbol.toStringTag] = "IndividualNonceMapAccess";
  
 
 
constructor( runtime: EntityRuntime,  actor: string) {this.runtime=runtime;this.actor=actor; views.add(this); }
  get size() { this.runtime.assertReadableMetadata(); return this.runtime.index.size(nonceIndex(this.actor)); }
  has(nonce: string) { this.runtime.assertReadableMetadata(); return this.runtime.index.has(nonceIndex(this.actor), nonce); }
  get(nonce: string): NonceReservation | undefined {
    if (!this.has(nonce)) return undefined;
    return this.runtime.nonceCell(this.actor, nonce)?.slots.nonce as NonceReservation | undefined;
  }
  set(nonce: string, value: NonceReservation): this {
    const cell = this.runtime.cell("intent", value.intentId); require(cell !== undefined, "NONCE_INTENT_MISSING");
    this.runtime.write("intent", value.intentId, "nonce", value); this.runtime.index.set(nonceIndex(this.actor), nonce); return this;
  }
  delete(nonce: string) { if (!this.has(nonce)) return false; const cell = this.runtime.nonceCell(this.actor, nonce); require(cell !== undefined, "NONCE_INTENT_MISSING"); delete cell!.slots.nonce; this.runtime.dirty.set(keyOf("intent", cell!.key), cell!); return this.runtime.index.delete(nonceIndex(this.actor), nonce); }
  clear() { for (const key of this.runtime.index.keys(nonceIndex(this.actor))) this.delete(key); }
  *entries(): MapIterator<[string, NonceReservation]> {
    this.runtime.assertReadableMetadata();
    for (const nonce of this.runtime.index.keys(nonceIndex(this.actor))) {
      const id = this.runtime.nonceIntent(this.actor, nonce); require(id !== undefined, "NONCE_RECORD_MISSING");
      for (const cell of this.runtime.lease("intent", id!)) yield [nonce, cell.slots.nonce as NonceReservation];
    }
  }
  *keys(): MapIterator<string> { this.runtime.assertReadableMetadata();yield* this.runtime.index.keys(nonceIndex(this.actor)); }
  *values(): MapIterator<NonceReservation> { for (const [, value] of this.entries()) yield value; }
  [Symbol.iterator](): MapIterator<[string, NonceReservation]> { return this.entries(); }
  forEach(callback: (v: NonceReservation, k: string, map: Map<string, NonceReservation>) => void, thisArg?: unknown) { for (const [k, v] of this.entries()) callback.call(thisArg, v, k, this); }
}

const capacityMembers=(id:string)=>JSON.stringify(["capacityTypes",id]);
/** At most the original eleven lifecycle members; one native Set per observed intent/event only. */
class CapacityIntentMap extends EntityMap<Set<EventType>> {
 constructor(runtime:EntityRuntime){super(runtime,"capacityIntents","intent","capacityTypes");}
 override get(id:string):Set<EventType>|undefined{
  if(!this.has(id))return undefined;const cell=this.runtime.cell("intent",id);require(cell!==undefined,"CAPACITY_INTENT_BODY_MISSING");
  if(cell!.slots.capacityTypes===undefined)cell!.slots.capacityTypes=this.runtime.readCapacityTypes(id);
  return cell!.slots.capacityTypes as Set<EventType>;
 }
 override delete(id:string){const deleted=super.delete(id);if(deleted)for(const type of this.runtime.readCapacityTypes(id))this.runtime.index.delete(capacityMembers(id),type);return deleted;}
 override *entries():MapIterator<[string,Set<EventType>]>{
  this.runtime.assertReadableMetadata();for(const id of this.runtime.index.keys(this.name))for(const cell of this.runtime.lease("intent",id)){
   if(cell.slots.capacityTypes===undefined)cell.slots.capacityTypes=this.runtime.readCapacityTypes(id);
   yield [id,cell.slots.capacityTypes as Set<EventType>];
  }
 }
}

class ActorMap {
readonly runtime: EntityRuntime;

  readonly [Symbol.toStringTag] = "NonceActorMapAccess";
  
 
constructor( runtime: EntityRuntime) {this.runtime=runtime; views.add(this); }
  get size() { this.runtime.assertReadableMetadata(); return this.runtime.index.size("nonceActors"); }
  has(actor: string) { this.runtime.assertReadableMetadata(); return this.runtime.index.has("nonceActors", actor); }
  get(actor: string): Map<string, NonceReservation> | undefined { return this.has(actor) ? this.runtime.actor(actor) : undefined; }
  set(actor: string, values: Map<string, NonceReservation>): this {
    const own = this.runtime.actor(actor);
    if (own !== values) { own.clear(); for (const [nonce, value] of values) own.set(nonce, value); }
    this.runtime.index.set("nonceActors", actor); return this;
  }
  delete(actor: string) { if (!this.has(actor)) return false; this.runtime.actor(actor).clear(); return this.runtime.index.delete("nonceActors", actor); }
  clear() { for (const actor of this.runtime.index.keys("nonceActors")) this.delete(actor); }
  *entries(): MapIterator<[string, Map<string, NonceReservation>]> { this.runtime.assertReadableMetadata(); for (const actor of this.runtime.index.keys("nonceActors")) yield [actor, this.runtime.actor(actor)]; }
  *keys(): MapIterator<string> { this.runtime.assertReadableMetadata(); yield* this.runtime.index.keys("nonceActors"); }
  *values(): MapIterator<Map<string, NonceReservation>> { for (const [, value] of this.entries()) yield value; }
  [Symbol.iterator](): MapIterator<[string, Map<string, NonceReservation>]> { return this.entries(); }
  forEach(callback: (v: Map<string, NonceReservation>, k: string, map: Map<string, Map<string, NonceReservation>>) => void, thisArg?: unknown) { for (const [k, v] of this.entries()) callback.call(thisArg, v, k, this); }
}

/** heldEvents (MEM-01 3C C2): the held history the held driver scanned (its borrowed descriptor and the scan's entry
 * identity); given only on the eligible route, it selects the held event backing (no spool). Without it the spool backing is
 * built exactly as before (heldHistoryBytes, C1, still bounds its offers). eventCacheEntries: the event cache's entry limit,
 * 1..1,024; when not given, 1,024 on the spool backing (as before) and 64 on the held backing (MEM-01 3C C3, its one reader
 * for the run). */
export type EntityRuntimeOptions=Readonly<{canonicalOrderBatch?:number;eventCacheEntries?:number;heldHistoryBytes?:number;heldEvents?:Readonly<{fd:number;identity:Identity}>;keepMemoryLedgerOpen?:boolean;tempParent?:string;bodyBudgetBytes?:number;entityCacheBudgetBytes?:number;workHooks?:WorkHooks;memoryLedger?:OwnerMemoryLedger;plannedRootsOnly?:boolean;plannedPositions?:Readonly<{values:Float64Array;count:number}>}>;
export class EntityRuntime {
  readonly state: MutableReplayState;
  readonly ledger:OwnerMemoryLedger;
  readonly keepMemoryLedgerOpen:boolean;
  readonly index:LogicalIndex;
  evidencePositions:EvidencePositionBacking|undefined;
  /** AMEND-S1 item 1: the registration-owned counter of 'evidencePositions' (DESIGN-02 s2.3 form 1). Every backing
   * created here, its descendants and their stores move it; a replaced backing moves it at close and at creation. */
  readonly evidenceBackingVersion=new BackingVersion();
  readonly foreignIndex:SourceIntentIndex;readonly foreignMembership:FileForeignMembership;readonly anchorList:PagedAnchorList;readonly packedItemGenerations:SourceIntentIndex;readonly dutySources:SourceIntentIndex;readonly obligationSources:SourceIntentIndex;
  readonly workParent:string;
 private ownedWorkParent:{path:string;dev:bigint;ino:bigint}|undefined;
 private releaseOwnedWorkParent(){const owned=this.ownedWorkParent;if(!owned)return;releaseWorkParent(owned.path);const stat=lstatSync(owned.path,{bigint:true});require(stat.isDirectory()&&!stat.isSymbolicLink()&&stat.dev===owned.dev&&stat.ino===owned.ino&&windowsInoExact(stat.dev,stat.ino),"ENTITY_WORK_PARENT_CHANGED");rmdirSync(owned.path);this.ownedWorkParent=undefined;}

  readonly dirty = new Map<string, Cell>(); // Writes/newborn staging only, never all read/iterated entities.
  readonly births = new Set<string>();
  readonly actors = new Map<string, NonceMap>(); // Event-local view descriptors, no nonce population.
  readonly frame: EntityFrame<string, RuntimeCell>;
  readonly five: EntityAdapters;
  readonly store: CompactRecordStore;
  readonly canonicalRecords: CanonicalRecordView;
  /** Stage-3A owners: canonical membership by presence and first-set stamps, without logical index rows (undefined otherwise). */
  readonly canonicalStamps: CanonicalStamps|undefined;
  readonly eventRecords: EventRecordTable;
  readonly undoRecords: FileUndoBacking;
  readonly rootMemo:KnownRootMemo|PlannedRootTable;
  /** The spool backing, or on the held driver's eligible route the held backing (MEM-01 3C C2): one interface. */
  readonly eventPayloads:EventPayloadBacking;
  readonly projectionHashBacking:PackedShadowHashes|PlannedRootTable;
  outcomeReferences:OutcomeReferenceMap|undefined;
  shadowHashBacking:PackedShadowHashes|undefined;
  shadowEventBacking:IndexedShadowEvents|undefined;
  readonly selector:PeriodSelector;
  readonly factFile:WorkFile;
  readonly factRows:AdmissionFactIndex; // Pair keys authenticated independently; historical facts stay outside canonical intent bodies.
  readonly pendingFacts = new Map<string, { intentId: string; admissionEventId: string; entries: readonly Fact[] }>();
  eventOpen = false; closed = false; acceptedEvents = 0; rejectedEvents = 0;
  #stopped = false;
  /** 3A item 2 (review 3A-01; DESIGN-06 B1: "Every existing assignment that stops the runtime ... marks its eligible registry
   * failed"): on a stage-3A ledger the first stop poisons the ledger at once, before the error reaches any observer, so a
   * latched owner whose own read, successor build, old-store close or commit failed can never close ELIGIBLE. Other
   * ledgers: unchanged (ruling D7). */
  get stopped(): boolean { return this.#stopped; }
  set stopped(value: boolean) { if (value && !this.#stopped && this.ledger?.stage3A === true) this.ledger.poison(); this.#stopped = value; }
  /** 3A item 3 (review 3A-01; PSEUDOCODE-06 common custody; A3 "On any partial commit poison and dispose"): on a stage-3A
   * ledger the first failure value this runtime saw is kept (a presence record), and the disposal after a failure stops
   * the runtime first and then runs every duty in its own attempt. Disposal errors are attached, in order, to the failure
   * the caller rethrows (the shared apply wrapper, replay.ts, rethrows its own error after reject(): reject never throws on
   * a stage-3A ledger, so that rethrow is never lost, except with a saved source failure, which reject throws itself:
   * MEM-01 3C C1, RULINGS-07 F4); if that value cannot carry them they are kept and reported by close. Other ledgers:
   * unchanged (ruling D7). */
  #failure: {value: unknown} | undefined;
  readonly #deferred: unknown[] = [];
  #recordFailure(error: unknown) { if (this.#failure === undefined) this.#failure = {value: error}; }
  #disposeAfterFailure(duties: ReadonlyArray<() => void>): unknown[] { this.stopped = true; const errors: unknown[] = []; for (const duty of duties) try { duty(); } catch (error) { errors.push(error); } return errors; }
  /** MEM-01 3C (C1), RULINGS-07 F4: the event backing's saved first source failure (a presence record), if any. commit(),
   * reject() and the read exit look at it first: a failure a transition swallowed (state.ts's genesis comparison, say) or a
   * wrapper that returned normally after it can never let the event commit, a rejection becomes fatal, and the saved value
   * is the error the caller sees. The shared apply wrapper (replay.ts) is unchanged. */
  #savedSourceFailure(): Readonly<{value: unknown}> | undefined { return this.eventPayloads?.sourceFailure; }
  #sourceFailureRejected = false;
  #attachToFirst(errors: readonly unknown[]): void {
    if (errors.length === 0) return; const pending = this.index.pending, first = this.#failure ?? (pending instanceof PendingLogicalMap ? pending.failure : undefined);
    if (first !== undefined) try { throwWithCleanup(first.value, errors, 'ENTITY_REJECT_FAILED'); } catch (thrown) { if (thrown === first.value) return; }
    this.#deferred.push(...errors);
  }
  rangeRows = 0; rangeActive = 0; rangePeak = 0; hydrationCalls = 0; birthBodyBytesPeak = 0;
  constructor(state: MutableReplayState,options:EntityRuntimeOptions={}) {
    this.ledger=options.memoryLedger??new OwnerMemoryLedger({stage3A:true});
    this.selector=new PeriodSelector(this.ledger.stage3A?this.ledger:undefined);
    this.keepMemoryLedgerOpen=options.keepMemoryLedgerOpen===true;
    const ledgerCleanup=()=>{if(!this.keepMemoryLedgerOpen)this.ledger.close();};
    const cleanup:Array<()=>void>=[ledgerCleanup,()=>this.selector.close()];
    const own=<T extends {close():void}>(value:T):T=>{cleanup.push(()=>value.close());return value;};
    try {
    this.state = state;if(options.tempParent===undefined){const path=newWorkParent('entity',this.ledger.stage3A?(buffers,use)=>this.ledger.withScratch('',buffers,use,'buffers'):undefined);const stat=lstatSync(path,{bigint:true});this.ownedWorkParent={path,dev:stat.dev,ino:stat.ino};this.workParent=path;cleanup.unshift(()=>this.releaseOwnedWorkParent());}else this.workParent=options.tempParent;this.foreignIndex=own(new SourceIntentIndex(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>this.assertOpen(),()=>{this.stopped=true;}));this.foreignMembership=new FileForeignMembership(this.foreignIndex);bindForeignMembership(state,this.foreignMembership);this.ledger.registerCounted('foreignCredentials',()=>this.foreignIndex.privateMemoryBuffers(),()=>this.foreignIndex.memoryBackingVersion,"tables");this.index=own(new LogicalIndex(this.ledger,this.workParent));this.anchorList=own(new PagedAnchorList(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>this.assertOpen(),()=>{this.stopped=true;}));require(state.anchors.length===0,'ANCHOR_BACKING_REQUIRES_EMPTY_STATE');state.anchors=this.anchorList.values;this.ledger.registerCounted('anchors',()=>this.anchorList.privateMemoryBuffers(),()=>this.anchorList.memoryBackingVersion,"tables");this.packedItemGenerations=own(new SourceIntentIndex(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>this.assertReadableMetadata(),()=>{this.stopped=true;}));this.ledger.registerCounted('packedItemGenerations',()=>this.packedItemGenerations.privateMemoryBuffers(),()=>this.packedItemGenerations.memoryBackingVersion,"tables");this.dutySources=own(new SourceIntentIndex(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>this.assertOpen(),()=>{this.stopped=true;}));this.obligationSources=own(new SourceIntentIndex(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>this.assertOpen(),()=>{this.stopped=true;}));this.ledger.registerCounted('dutySources',()=>this.dutySources.privateMemoryBuffers(),()=>this.dutySources.memoryBackingVersion,"tables");this.ledger.registerCounted('obligationSources',()=>this.obligationSources.privateMemoryBuffers(),()=>this.obligationSources.memoryBackingVersion,"tables");this.factFile=own(new WorkFile({tempParent:this.workParent,memoryLedger:this.ledger}));this.factFile.setDependencyLiveBytes(0);this.factRows=own(new AdmissionFactIndex(this.workParent,this.ledger));this.rootMemo=options.plannedRootsOnly?own(new PlannedRootTable(options.plannedPositions?.values??new Float64Array(0),options.plannedPositions?.count??0,()=>this.assertOpen(),()=>state.events.length-1)):own(new KnownRootMemo(this.workParent,this.ledger));
    require(state.events.length===0,"INDEXED_EVENT_BACKING_REQUIRES_EMPTY_STATE");const held=options.heldEvents;this.eventPayloads=own(held!==undefined?new HeldEventBacking(this.workParent,()=>this.assertOpen(),this.ledger,options.eventCacheEntries??HELD_EVENT_CACHE_ENTRIES,{fd:held.fd,identity:held.identity,hasher:()=>state.hasher}):new IndexedEventBacking(this.workParent,()=>this.assertOpen(),this.ledger,options.eventCacheEntries??1024,options.heldHistoryBytes));state.events=this.eventPayloads.events;
    const eventMetadata=this.eventPayloads.bindReplayMetadata();state.eventHistoryHashes=eventMetadata.hashes;state.eventPositionsById=eventMetadata.positions;views.add(eventMetadata.positions);
    require(state.projectionHeads.length===0,"PACKED_PROJECTION_REQUIRES_EMPTY_STATE");
    this.projectionHashBacking=this.rootMemo instanceof PlannedRootTable?this.rootMemo:own(new PackedShadowHashes(()=>this.assertOpen()));state.projectionHeads=this.projectionHashBacking.values;
    // Record scratch follows the staging budget on every bounded owner.
    this.eventRecords = own(new EventRecordTable(state,this.eventPayloads.bindCanonicalLeaves(),this.ledger.boundedStaging ? this.ledger : undefined));
    this.store = own(new CompactRecordStore({ ...options.workHooks,memoryLedger:this.ledger,bodyBudgetBytes: options.bodyBudgetBytes??64*1024**2, tempParent: this.workParent, eventProvider: {
      count: () => this.eventRecords.length, largestBody: () => this.eventRecords.largestCanonicalBodyBytes,
      leaf: p => this.eventRecords.leaf(p), record: p => this.eventRecords.record(p),
      withLeaf: (p,use) => this.eventRecords.withLeaf(p,use),
      // MEM-01 3C-2: the eligible route's store path goes through the table's event-record memo (canonical-record-backing.ts).
      ...(this.eventRecords.memoized ? { stored: (p: number) => this.eventRecords.storeLookup(p) } : {}),
    } }));
    require(state.stateRecords.size === 0, "CANONICAL_BACKING_REQUIRES_EMPTY_STATE");
    this.canonicalStamps = this.ledger.stage3A ? own(new CanonicalStamps(this.store, this.eventRecords, () => this.index.takeSequence(), options.canonicalOrderBatch)) : undefined;
    this.canonicalRecords = new CanonicalRecordView(this.store, this.eventRecords, this.index,
      () => require(!this.closed, "ENTITY_OWNER_UNAVAILABLE"), () => this.assertOpen(), () => state.events.length - 1, {read:(key,load,pin)=>this.readPinned("canonical",key,load,pin),invalidate:key=>this.invalidateRead("canonical",key)}, this.canonicalStamps);
    views.add(this.canonicalRecords); state.stateRecords = this.canonicalRecords;
    state.sortedRecordKeys=new CompactSortedKeys(this.store,()=>require(!this.closed,"ENTITY_OWNER_UNAVAILABLE"),()=>{this.stopped=true;this.ledger.refuse();});
    this.undoRecords = own(new FileUndoBacking(this.workParent,{},this.ledger,{stable:()=>this.eventPayloads.assertStable(),failed:()=>{this.stopped=true;this.ledger.refuse();},head:()=>this.store.verifiedRoot(),headMetrics:()=>this.store.rootMetrics(),knownRoots:this.rootMemo,plannedOnly:options.plannedRootsOnly===true})); state.rootLog.useUndoBacking(this.undoRecords);
    this.frame = own(new EntityFrame({ hydrate: full => this.hydrate(full) }, {
      beginEvent: () => {},
      stage: (_full, cell) => { if("id" in cell)return this.five.stageForOwner(cell);const body = this.store.get(cell.kind, cell.key); require(body !== undefined, "COMMITTED_BODY_REQUIRED");this.stageCapacityMetadata(cell,body!); this.ledger.releaseProjection(_full);return canonicalBodyBytes(body!, this.ledger); },
      commitEvent: () => {},
      discardEvent: () => { this.index.discard();this.eventPayloads.discard(); },
    }, options.entityCacheBudgetBytes));
    const full=(key:string)=>{const at=key.indexOf('\0');return JSON.stringify([key.slice(0,at),key.slice(at+1)]);};
    const owner=this;
    // Immutable latest-event journal rows survive commit until Store takes them.
    // Representation bytes are diagnostic, never added to physical-buffer/heap totals.
    this.ledger.registerRetainedRepresentation('latestRecordChanges',()=>this.state.lastRecordChanges);
    const bridge:AdapterFrame={beginEvent:()=>{},commitEvent:()=>{},trimBetweenRequests:()=>{},counts:()=>this.frame.counts(),
      get:key=>this.frame.get(full(key)) as AdapterCell|undefined,
      set:(key,cell,bytes)=>this.frame.set(full(key),cell,bytes) as AdapterCell,
      entries:function*(keys){function* names(){for(const key of keys)yield full(key);}for(const [key,cell]of owner.frame.entries(names()))yield [key,cell as AdapterCell] as const;},
    };
    this.five=own(new EntityAdapters(fivePorts(this),8*1024*1024,bridge));
    // MEM-01 stage 1: every provider that can hold more than a fixed handful of buffers reports an exact change
    // counter (backing-version.ts). 3A-R09: on a stage-3A ledger eventTables (its table's counter) and eventStaging (its own
    // issued counter) are counted too; on any other ledger they are registered exactly as before 3A (ruling D7).
    const shadowVersion=new CompositeBackingVersion();
    this.ledger.registerCounted('evidencePositions',()=>this.evidencePositions?.privateMemoryBuffers()??[],()=>this.evidenceBackingVersion.value,"tables");
    if(this.ledger.stage3A){this.ledger.registerCounted("eventTables",()=>this.eventPayloads.privateTableBuffers(),()=>this.eventPayloads.table.memoryBackingVersion,"tables");this.ledger.registerCounted("eventStaging",()=>this.eventPayloads.privateStagingBuffers(),()=>this.eventPayloads.stagingVersion.value,"staging");}
    else{this.ledger.registerVersioned("eventTables",()=>this.eventPayloads.privateTableBuffers(),()=>this.eventPayloads.table.memoryBackingVersion,"tables");this.ledger.register("eventStaging",()=>this.eventPayloads.privateStagingBuffers(),"staging");}
    this.ledger.registerCounted("projectionHeads",()=>this.projectionHashBacking.buffers(),()=>this.projectionHashBacking.memoryBackingVersion,"tables");
    this.ledger.registerCounted("shadowHashes",function*(){if(owner.shadowHashBacking!==undefined)yield*owner.shadowHashBacking.buffers();},()=>optionalBackingVersion(shadowVersion,owner.shadowHashBacking),"tables");
    this.ledger.registerCounted("storeTables",()=>this.store.privateTableBuffers(),()=>this.store.tableBackingVersion,"tables");this.ledger.registerCounted("storeBodies",()=>this.store.privateBodyBuffers(),()=>this.store.bodyBackingVersion,"bodiesInMemory");
    for(const [name,buffers,version] of this.index.memoryProviders())this.ledger.registerCounted(name,buffers,version,"tables");
    // stage-3A: the canonical stamps (8 bytes per row slot and per event) and the live enumeration batches.
    {const stamps=this.canonicalStamps;if(stamps!==undefined){this.ledger.registerCounted("canonicalOrder",()=>stamps.privateMemoryBuffers(),()=>stamps.memoryBackingVersion,"tables");this.ledger.registerTextBound("canonicalOrderWorkspace",()=>stamps.workspaceBytes,"tables");}}
    // 3A-R15: the stage-3A pending map's text, twice its UTF-16 units, under staging (its buffers stay the logicalPending provider).
    {const index=this.index,pending=index.pending;if(pending instanceof PendingLogicalMap)this.ledger.registerTextBound("logicalPendingText",()=>pending.textBytes+index.activeLookupTextBytes,"staging");}
    this.ledger.registerCounted("factIndex",function*(){yield*owner.factRows.descriptorBuffers();yield*owner.factRows.lookup.privateMemoryBuffers();},()=>owner.factRows.memoryBackingVersion,"tables");
    this.ledger.registerCounted("selector",()=>this.selector.privateMemoryBuffers(),()=>this.selector.memoryBackingVersion,"tables");
    this.ledger.registerCounted("eventRows",()=>this.eventRecords.privateMemoryBuffers(),()=>this.eventRecords.memoryBackingVersion,"tables");
    this.ledger.registerCounted("undoRows",()=>this.undoRecords.privateMemoryBuffers(),()=>this.undoRecords.memoryBackingVersion,"tables");
    this.ledger.registerCounted("knownRoots",()=>this.rootMemo.privateMemoryBuffers(),()=>this.rootMemo.memoryBackingVersion,"tables");
    bindEntityFacts(state, { get: id => this.facts(id), set: (id, facts) => {
      this.assertOpen(); const admissionEventId = this.admissionId(id); require(admissionEventId !== undefined, "ADMISSION_FACT_BINDING_REQUIRED");
      const full=JSON.stringify([id,admissionEventId]);const value={intentId:id,admissionEventId:admissionEventId!,entries:boundedFacts(facts)};this.pendingFacts.set(full,value);this.ledger.track("facts",full,value);
      // Preserve the ordinary recordRefs membership/order through its file-backed metadata view.
      require(this.outcomeReferences!==undefined,"ADMISSION_FACT_REFERENCE_OWNER_REQUIRED");
      this.outcomeReferences!.set(admissionBudgetFactsKey(id),Object.freeze({entries:value.entries}));
    } });
    } catch(primary) {
      this.closed=true;this.stopped=true;
      // 3A item 5: on a stage-3A ledger the ledger (already poisoned by the stop) is finalized last, after the owned
      // work-parent removal. Other ledgers: today's order (ruling D7).
      const order=[...cleanup].reverse();if(this.ledger.stage3A){order.splice(order.indexOf(ledgerCleanup),1);order.push(ledgerCleanup);}
      const errors:unknown[]=[];for(const step of order)try{step();}catch(error){errors.push(error);}
      if(errors.length>0)throw new AggregateError([primary,new AggregateError(errors,"ENTITY_CONSTRUCTION_CLEANUP_FAILED")],"ENTITY_CONSTRUCTION_AND_CLOSE_FAILED");
      throw primary;
    }
  }
  /** 3A-R03: the replacement backing is built first, swapped and published, then the old one closes; a failure of
   * either step stops the runtime and keeps its error primary. */
  /** Review 3A-02 finding 6 (ruling D7): any ledger other than stage-3A replaces the top backing as at aa004ae (close the old
   * one, then build; a failure stops nothing). Stage-3A ledgers keep the R03 custody below. */
  createEvidencePositionBacking(){this.assertReadableMetadata();if(!this.ledger.stage3A){this.evidencePositions?.close();this.evidencePositions=new EvidencePositionBacking(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>{this.stopped=true;},this.evidenceBackingVersion);this.evidenceBackingVersion.bump();return this.evidencePositions;}const old=this.evidencePositions;try{this.evidencePositions=new EvidencePositionBacking(this.workParent,this.ledger,()=>this.assertReadableMetadata(),()=>{this.stopped=true;},this.evidenceBackingVersion);this.evidenceBackingVersion.bump();}catch(e){this.stopped=true;throw e;}try{old?.close();}catch(e){this.stopped=true;throw e;}return this.evidencePositions;}
  createShadowHashes(initial:ContentHash):ContentHash[]{
    this.assertOpen();require(this.shadowHashBacking===undefined,"SHADOW_HASHES_ALREADY_BOUND");
    const backing=new PackedShadowHashes(()=>this.assertOpen());this.shadowHashBacking=backing;moveBackingEpoch();backing.values.push(initial);return backing.values;
  }
  createShadowEvents(genesis:CanonicalEvent,format:HistoryFormat,until:number):CanonicalEvent[]{
    this.assertOpen();require(this.shadowEventBacking===undefined,"SHADOW_EVENTS_ALREADY_BOUND");
    this.shadowEventBacking=new IndexedShadowEvents(this.eventPayloads,genesis,format,until,()=>this.assertOpen());return this.shadowEventBacking.events;
  }
  assertReadableMetadata() { require(!this.stopped && !this.closed, "ENTITY_OWNER_UNAVAILABLE"); }
  assertOpen() { require(this.eventOpen && !this.stopped && !this.closed, "ENTITY_OWNER_NOT_OPEN"); }
  readonly pinnedReads=new Map<string,unknown>();
  readPinned<T>(family:string,key:string,load:()=>T|undefined,pin=true):T|undefined {
    const id=JSON.stringify([family,key]);
    if(this.eventOpen&&this.pinnedReads.has(id))return this.pinnedReads.get(id) as T;
    const value=load();
    if(this.eventOpen&&pin&&value!==undefined){this.ledger.track('pinnedRead',id,value);this.pinnedReads.set(id,value);}
    return value;
  }
  invalidateRead(family:string,key:string){const id=JSON.stringify([family,key]);this.pinnedReads.delete(id);this.ledger.release('pinnedRead',id);}
  readPinCounts(){let canonical=0,reference=0;for(const key of this.pinnedReads.keys()){const family=JSON.parse(key)[0];if(family==='canonical')canonical++;else if(family==='reference')reference++;}return {canonical,reference,total:this.pinnedReads.size};}
  clearReadPins(){this.pinnedReads.clear();this.ledger.releaseBucket('pinnedRead');}
  private eventStart: {head:unknown;events:number;records:number}|undefined;
  begin() { require(!this.stopped && !this.closed && !this.eventOpen, "ENTITY_EVENT_PHASE"); this.eventStart={head:this.state.head,events:this.state.events.length,records:this.state.stateRecords.size};this.ledger.begin();this.frame.beginEvent(); this.index.begin(); this.eventOpen = true; this.dirty.clear(); this.births.clear(); this.pendingFacts.clear(); this.actors.clear(); this.five.beginEvent(); }
  cell(kind: Kind, key: string): Cell | undefined { this.assertOpen(); const full = keyOf(kind, key); return this.dirty.get(full) ?? this.frame.get(full) as Cell|undefined; }
  write(kind: Kind, key: string, slot: Slot, value: unknown) {
    this.assertOpen(); const full = keyOf(kind, key); let cell = this.cell(kind, key);
    if (cell === undefined) { cell = { kind, key, slots: {} }; this.births.add(full); }
    cell.slots[slot] = value; this.dirty.set(full, cell);this.ledger.track(this.births.has(full)?"newbornProjection":"writtenProjection",full,cell.slots);
  }
  *lease(kind: Kind, key: string): Generator<Cell> {
    this.assertOpen(); const full = keyOf(kind, key), pending = this.dirty.get(full);
    if (pending !== undefined) { yield pending; return; }
    function* one() { yield full; }
    for (const [, cell] of this.frame.entries(one())) yield cell as Cell;
  }
  eventContext():EntityContext {
    const s=this.state,migrated=s.genesis.migratedFrom;
    const inPrefix=(p:number)=>migrated!==undefined&&p<=migrated.position;
    const eventAt=(p:number):CanonicalEvent=>{const event=s.events[p],record=this.store.get("event",positionKey(p));require(event!==undefined&&record!==undefined&&event.id===record.eventId&&event.type===record.type&&event.timestamp===record.timestamp,"AUTHENTICATED_EVENT_MISMATCH");return Object.freeze({...event!,data:captureValue(event!.data,{maxTotalBytes:8*1024*1024,maxDepth:29})}) as CanonicalEvent;};
    return {eventAt,headAt:p=>Object.freeze({hash:inPrefix(p)?s.shadowHashes![p]!:s.eventHistoryHashes[p]!,position:p,canonicalTime:s.events[p]!.timestamp}),algorithmAt:p=>inPrefix(p)&&migrated!==undefined?hashAlgorithmOf(migrated.format):s.hashAlgorithm,admissionSourceEvent:p=>inPrefix(p)&&migrated!==undefined?invertTranscription(eventAt(p),migrated.format):eventAt(p),timestampAt:p=>s.events[p]!.timestamp,formatAt:p=>inPrefix(p)&&migrated!==undefined?migrated.format:s.format};
  }
  hydrate(full: string) {
    const [kind, key] = JSON.parse(full) as [Kind|FiveKind, string];
    if(isFive(kind)){const cell=this.five.hydrateForOwner(kind,key);if(cell===undefined)return undefined;this.hydrationCalls++;return {value:cell as RuntimeCell,bodyBytes:cell.bodyBytes!};}
    const body = this.store.get(kind, key);
    if (body === undefined) return undefined;
    this.hydrationCalls++; const slots: Cell["slots"] = {};
    if(kind==="observation"||kind==="reconciliation-cursor"||storedKinds.has(kind)){
      slots.value=captureValue(body) as Rec; // Distinct immutable projection; never freeze shared store decode/cache internals.
    }else if(kind==="succession"){
      const h=deriveSuccession(captureValue(body) as Rec);slots.value=h.entry.value;slots.successionRefs=h.refs;
    }else if(kind==="receipt"){
      slots.value=deriveReceipt(body,this.eventContext()).entry.value;
    }else if(kind==="obligation"){
      slots.capacitySource=(body.record as Rec).sourceIntentId;
      const h=deriveObligation(body,this.eventContext());slots.value=h.entry.value;if(h.refs!==undefined)slots.obligationRefs=h.refs;
    }else if(kind==="duty"){
      slots.capacitySource=(body.record as Rec).sourceIntentId;
      const policy=body.policy as Rec|null|undefined;if(policy!==null&&policy!==undefined)slots.capacityQuota=capacityQuotaValues(policy.dispositionCount as number,policy.contestCount as number);
      const h=deriveDuty(body,this.eventContext());slots.value=h.entry.value;
      if(h.reviews!==undefined)slots.dutyReviews=h.reviews.value;
      if(h.policy!==undefined)slots.dutyPolicy=h.policy.value;
      if(h.dispositions!==undefined)slots.dutyDispositions=h.dispositions.value;
    }else if (kind === "intent") {
      const s = this.state, migrated = s.genesis.migratedFrom;
      const inPrefix = (p: number) => migrated !== undefined && p <= migrated.position;
      const eventAt = (p: number): CanonicalEvent => {
        const event = s.events[p], record = this.store.get("event", positionKey(p));
        require(event !== undefined && record !== undefined && event.id === record.eventId && event.type === record.type && event.timestamp === record.timestamp, "AUTHENTICATED_EVENT_MISMATCH");
        return Object.freeze({ ...event!, data: captureValue(event!.data, { maxTotalBytes: 8 * 1024 * 1024, maxDepth: 29 }) }) as CanonicalEvent;
      };
      const h = hydrateIntent(body, {
        eventAt,
        headAt: (p: number): HistoryHead => Object.freeze({ hash: inPrefix(p) ? s.shadowHashes![p]! : s.eventHistoryHashes[p]!, position: p, canonicalTime: s.events[p]!.timestamp }),
        algorithmAt: p => inPrefix(p) && migrated !== undefined ? hashAlgorithmOf(migrated.format) : s.hashAlgorithm,
        admissionSourceEvent: p => inPrefix(p) && migrated !== undefined ? invertTranscription(eventAt(p), migrated.format) : eventAt(p),
      });
      slots.declaration = h.declaration.value; slots.declarationPosition = h.declaration.position; if (h.admission !== undefined) slots.admission = h.admission.value;
      if (h.nonceReservation !== undefined) slots.nonce = h.nonceReservation.value;
      if(h.consumption!==undefined)slots.consumption=h.consumption.value;
      if(h.outcomes!==undefined){slots.outcomes=h.outcomes.entry.value;slots.outcomeRefs=h.outcomes.refs;}
      if(h.observations!==undefined)slots.observations=h.observations.value;
    } else slots.value = kind === "usage" ? deriveUsage(key, body).value : kind === "nonce" ? deriveNonce(key, body).value : deriveBudgetUsage(key, body).value;
    return { value: { kind, key, slots } as RuntimeCell, bodyBytes: canonicalBodyBytes(body, this.ledger) };
  }
  readCapacityTypes(id:string):Set<EventType>{
    this.assertOpen();const name=capacityMembers(id),count=this.index.size(name),ordered:Array<readonly[number,EventType]>=[];
    require(count<=CAPACITY_LIFECYCLE_TYPES.length,"CAPACITY_MARK_COUNT");
    // Fixed eleven candidate probes, never a scan of preceding intents' member populations.
    if(count>0)for(const type of CAPACITY_LIFECYCLE_TYPES){const pending=this.index.pendingRow(name,type);
      if(pending!==undefined){if(pending.present)ordered.push([pending.sequence,type]);continue;}
      const row=this.index.committedRow(name,type);if(row===undefined)continue;
      const [owner,member,sequence]=this.index.read(row);require(owner===name&&member===type,"CAPACITY_MARK_BINDING");ordered.push([sequence,type]);
    }
    require(ordered.length===count,"CAPACITY_MARK_COUNT");ordered.sort((a,b)=>a[0]-b[0]);return new Set(ordered.map(([,type])=>type));
  }
  stageCapacityMetadata(cell:Cell,body:Rec){
    if(cell.slots.capacitySource!==undefined)require(cell.slots.capacitySource===(body.record as Rec).sourceIntentId,"CAPACITY_SOURCE_MISMATCH");
    if(cell.slots.capacityQuota!==undefined){const policy=body.policy as Rec|null|undefined;require(policy!==null&&policy!==undefined,"CAPACITY_POLICY_MISSING");const expected=capacityQuotaValues(policy!.dispositionCount as number,policy!.contestCount as number),actual=cell.slots.capacityQuota as typeof expected;require(actual.dispositions===expected.dispositions&&actual.contests===expected.contests,"CAPACITY_QUOTA_MISMATCH");}
    const types=cell.slots.capacityTypes as Set<EventType>|undefined;if(types===undefined)return;
    require(cell.kind==="intent"&&types.size<=CAPACITY_LIFECYCLE_TYPES.length,"CAPACITY_MARK_COUNT");const name=capacityMembers(cell.key);
    for(const type of types)require(CAPACITY_LIFECYCLE_TYPES.includes(type),"CAPACITY_MARK_TYPE");
    this.ledger.track("writtenProjection",keyOf(cell.kind,cell.key),{...cell.slots,capacityTypes:[...types]});
    const previous=[...this.readCapacityTypes(cell.key)],desired=[...types],survivors=previous.filter(type=>types.has(type)),appended=desired.filter(type=>!previous.includes(type));
    const incremental=[...survivors,...appended],reordered=incremental.length!==desired.length||incremental.some((type,i)=>type!==desired[i]);
    for(const type of previous)if(reordered||!types.has(type))this.index.delete(name,type);
    for(const type of types)this.index.set(name,type);
  }
  actor(id: string): NonceMap { this.assertOpen(); let view = this.actors.get(id); if (view === undefined) { view = new NonceMap(this, id); this.actors.set(id, view); } return view; }
  nonceIntent(actor: string, nonce: string): string | undefined {
    // Existing canonical nonceRecords is an individual id index, not a new actor collection.
    for (const cell of this.dirty.values()) if (cell.kind === "intent") {
      const declaration = cell.slots.declaration as IntentDeclarationRecord | undefined;
      if (declaration?.data.actorId === actor && declaration.data.nonce === nonce) return cell.key;
    }
    // Authentication/key derivation is the engine's own hashCanonical, bound at install below.
    return this.nonceLookup(actor, nonce);
  }
  nonceLookup: (actor: string, nonce: string) => string | undefined = () => { throw new Error("NONCE_INDEX_UNBOUND"); };
  nonceCell(actor: string, nonce: string) { const id = this.nonceIntent(actor, nonce); return id === undefined ? undefined : this.cell("intent", id); }
  admissionId(id: string): string | undefined {
    const pending = this.dirty.get(keyOf("intent", id));
    if (pending !== undefined) return (pending.slots.admission as IntentAdmissionRecord | undefined)?.admissionEventId;
    const value = this.store.get("intent", id)?.admissionEventId;
    require(value === undefined || value === null || typeof value === "string", "ADMISSION_FACT_SOURCE_DOMAIN"); return value === null ? undefined : value as string | undefined;
  }
  facts(id: string): ReadonlyMap<string, number | null> | undefined {
    this.assertReadableMetadata(); const admissionEventId = this.admissionId(id); if (admissionEventId === undefined) return undefined;
    const key = JSON.stringify([id, admissionEventId]), pending = this.pendingFacts.get(key);
    if (pending !== undefined) return new Map(pending.entries);
    const row = this.factRows.get(key); if (row === undefined) return undefined;
    const raw = this.factFile.read(row.offset, row.bytes); require(createHash("sha256").update(raw).digest("hex") === row.sha256, "ADMISSION_FACT_CHECKSUM");
    const value = JSON.parse(raw.toString("utf8"));
    require(value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).join(",") === "intentId,admissionEventId,entries" && value.intentId === id && value.admissionEventId === admissionEventId && Array.isArray(value.entries) && value.entries.length === row.entries, "ADMISSION_FACT_BINDING");
    return new Map(boundedFacts(value.entries));
  }
  commit() {
    const held = this.#savedSourceFailure(); if (held !== undefined) { if (this.ledger.stage3A) this.#recordFailure(held.value); this.stopped = true; throw held.value; }
    this.assertOpen();
    try {
      // The REAL applyStateRecords has already written this same backing through CanonicalRecordView.
      this.store.commit(); this.five.commitEvent();
      for(const change of this.state.lastRecordChanges??[])if(change.kind==='session'||change.kind==='counterparty')this.foreignMembership.setEntity(JSON.stringify([change.kind,change.key]),foreignEntityKeys(change.kind,change.record));
      let birthBytes = 0;
      for (const full of this.births) {
        const cell = this.dirty.get(full)!; const body = this.store.get(cell.kind, cell.key); require(body !== undefined, "NEW_CANONICAL_BODY_MISSING");
        const bytes = canonicalBodyBytes(body!, this.ledger); birthBytes += bytes;
        this.frame.set(full, cell, bytes); // Count actual source-derived body bytes; never a synthetic1-byte placeholder.
      }
      this.birthBodyBytesPeak = Math.max(this.birthBodyBytesPeak, birthBytes);
      this.frame.commitEvent();
      // 3B S3c: each fact row's packet in a slot of one scope on line staging (as its dedicated copy was): appended, hashed and
      // measured inside it; the row keeps offset, length and digest.
      for (const [key,facts] of this.pendingFacts) {
        const packet = writeJsonPacket(this.factFile, this.ledger, facts);
        this.factRows.set(key, {offset:packet.offset, bytes:packet.bytes, entries:facts.entries.length, sha256:packet.sha256});
        this.factFile.setDependencyLiveBytes(this.factRows.metrics().liveValueBytes);
      }
      this.index.commit();if(this.eventPayloads.hasProvisional)this.eventRecords.withLeaf(this.eventRecords.length-1, leaf => this.eventPayloads.commit(leaf), "staging");this.outcomeReferences?.committedCoverage();this.shadowEventBacking?.committed();this.index.maybeCompact();this.ledger.commit();this.clearReadPins();
      if(this.canonicalStamps!==undefined)residentArena(this.ledger)?.grantCommittedEvents(this.eventRecords.length);
      this.acceptedEvents++; this.eventOpen = false; this.dirty.clear(); this.births.clear(); this.pendingFacts.clear(); this.actors.clear();
      this.frame.trimBetweenRequests(0); // Commit-point cold path exercised, not a larger budget or hidden ordinary fallback.
    } catch (error) { if (this.ledger.stage3A) this.#recordFailure(error); this.stopped = true; throw error; }
  }
  reject(fatal=true) {
    // F4: with a saved source failure the rejection is fatal and throws that failure. The apply wrapper calls reject()
    // again from its catch after a throwing reject(false); that second call throws the same value and disposes nothing.
    const held=this.#savedSourceFailure();
    if(held!==undefined){if(!this.#sourceFailureRejected){this.#sourceFailureRejected=true;this.rejectedEvents++;if(this.ledger.stage3A)this.#recordFailure(held.value);this.#fatalDiscard();}throw held.value;}
    this.rejectedEvents++;
    if(fatal){this.#fatalDiscard();return;}
    try {
      require(!this.stopped&&!this.closed&&this.eventOpen,"ENTITY_REFUSAL_PHASE");
      const before=this.eventStart;
      require(before!==undefined&&this.state.head===before.head&&this.state.events.length===before.events&&this.state.stateRecords.size===before.records,"ENTITY_REFUSAL_COMMITTED_CHANGE");
      require(this.dirty.size===0&&this.births.size===0&&this.pendingFacts.size===0,"ENTITY_REFUSAL_DIRTY_CHANGE");
      this.frame.discardEvent();this.five.discardOwnerEvent();this.clearReadPins();this.actors.clear();
      this.ledger.commit();this.eventOpen=false;this.eventStart=undefined;
    }catch(error){if(this.ledger.stage3A){this.#recordFailure(error);throwWithCleanup(error,this.#disposeAfterFailure([()=>this.ledger.refuse()]),'ENTITY_REFUSAL_FAILED');}this.stopped=true;this.ledger.refuse();throw error;}
  }

  /** The fatal rejection's disposal, as before C1 (stage-3A: every duty in its own attempt, errors attached to the first
   * failure; other ledgers: in order, the first throw propagating). */
  #fatalDiscard(){
    if(this.ledger.stage3A){this.#attachToFirst(this.#disposeAfterFailure([()=>this.index.discard(),()=>this.eventPayloads.discard(),()=>this.outcomeReferences?.discardedCoverage(),()=>this.clearReadPins(),()=>this.ledger.refuse()]));return;}
    this.index.discard();this.eventPayloads.discard();this.outcomeReferences?.discardedCoverage();this.stopped=true;this.clearReadPins();this.ledger.refuse();
  }
  compactMetadata(){require(!this.closed&&!this.stopped&&!this.eventOpen,"ENTITY_COMPACTION_PHASE");try{this.index.compact();}catch(error){if(this.ledger.stage3A){this.#recordFailure(error);throwWithCleanup(error,this.#disposeAfterFailure([()=>this.ledger.refuse()]),'ENTITY_COMPACTION_FAILED');}this.stopped=true;this.ledger.refuse();throw error;}}
  read<T>(operation: () => T): T {
    require(!this.stopped && !this.closed && !this.eventOpen, "ENTITY_READ_PHASE");
    // Review 3A-02 finding 1: on a stage-3A ledger the read's setup is inside the failure boundary (a fault there stops the
    // runtime and refuses, as a fault in the read does). Other ledgers: unchanged (ruling D7).
    const begin=()=>{this.ledger.begin();this.frame.beginEvent(); this.index.begin(); this.eventOpen = true;this.five.beginEvent();};
    if(!this.ledger.stage3A)begin();
    // F4: at the read's exit, normal or not, a saved source failure is checked first and is the error thrown.
    try { if(this.ledger.stage3A)begin(); const result = operation(); const held = this.#savedSourceFailure(); if (held !== undefined) throw held.value; this.five.commitEvent();this.frame.commitEvent(); this.index.commit();this.ledger.commit();this.clearReadPins(); this.eventOpen = false; this.actors.clear(); this.frame.trimBetweenRequests(0); this.eventPayloads.trimReadCache(); return result; }
    catch (thrown) { const held = this.#savedSourceFailure(), error = held === undefined ? thrown : held.value; if(this.ledger.stage3A){this.#recordFailure(error);throwWithCleanup(error,this.#disposeAfterFailure([()=>this.clearReadPins(),()=>this.ledger.refuse()]),'ENTITY_READ_FAILED');} this.stopped = true;this.clearReadPins();this.ledger.refuse(); throw error; }
  }
  *budgetRange(id: string, from: number, to: number) {
    for (const period of this.selector.range(id, from, to)) {
      const key = `${id}/${period}`, pending = this.dirty.get(keyOf("budgetUsage", key));
      const record = pending?.slots.value as BudgetUsageRecord | undefined ?? this.store.get("budgetUsage", key) as BudgetUsageRecord | undefined;
      require(record !== undefined, "PERIOD_SELECTOR_ROW_MISSING"); this.rangeActive++; this.rangeRows++; this.rangePeak = Math.max(this.rangePeak, this.rangeActive);
      try { yield { key, record: record! }; } finally { this.rangeActive--; }
    }
  }
  /** Partial semantic owner totals; never add these lengths to the physical ledger again. */
  /** The work files this runtime's components hold, gathered from each component (never from the ledger's registry), for
   * the seal registry's OPEN and CLOSE cross-check. No guard runs: it reads ownership only. Historical-root query files
   * live only inside one synchronous query (FileUndoBacking) and compaction candidates inside one compaction. */
  *workFiles():IterableIterator<WorkFile>{
    yield* this.foreignIndex.workFiles();yield* this.store.workFiles();if(this.evidencePositions!==undefined)yield* this.evidencePositions.workFiles();
    yield* this.anchorList.workFiles();yield* this.packedItemGenerations.workFiles();yield* this.dutySources.workFiles();yield* this.obligationSources.workFiles();
    yield this.factFile;yield* this.factRows.workFiles();yield* this.index.workFiles();yield* this.undoRecords.workFiles();
    if(this.rootMemo instanceof KnownRootMemo)yield* this.rootMemo.workFiles();yield* this.eventPayloads.workFiles();
    if(this.outcomeReferences!==undefined)yield* this.outcomeReferences.workFiles();
  }
  backingWorkFileInputs(){
    this.assertReadableMetadata();require(!this.eventOpen,'ENTITY_WORKFILE_EVENT_OPEN');
    const sources=new Set<SourceIntentIndex>([this.foreignIndex,this.packedItemGenerations,this.dutySources,this.obligationSources,this.anchorList.backing]);
    if(this.outcomeReferences)sources.add(this.outcomeReferences.workFileBacking());
    if(this.evidencePositions)for(const backing of this.evidencePositions.workFileBackings())sources.add(backing);
    let sourceLivePacketBytes=0,sourceCompactions=0;
    for(const source of sources){const m=source.workFileMetrics();sourceLivePacketBytes+=m.livePacketBytes;sourceCompactions+=m.compactions;}
    const store=this.store.metrics(),logical=this.index.metrics(),facts=this.factRows.metrics();
    const values={sourceLivePacketBytes,sourceCompactions,sourceOwners:sources.size,
      canonicalLiveBytes:store.workFileLiveBytes!,canonicalCompactions:store.workFileCompactions!,
      logicalLivePacketBytes:logical.keyFileLiveBytes,logicalCompactions:logical.compactions,
      factValueLiveBytes:facts.liveValueBytes,factKeyLiveBytes:facts.keyFileBytes};
    require(Object.values(values).every(n=>Number.isSafeInteger(n)&&n>=0),'ENTITY_WORKFILE_COUNT');
    return Object.freeze({scope:'SELECTED_BACKING_SEMANTIC_INPUTS' as const,complete:false as const,values:Object.freeze(values),
      missing:Object.freeze(['Gateway metadata frame dependencies','Descriptor-page live-byte policy','Remaining private backing inventory'])});
  }
  /** Measured secondary pages and separate descriptor buffers, never a guessed public X. */
  secondaryAllocationInventory(){
    this.assertReadableMetadata();require(!this.eventOpen,'ENTITY_INDEX_EVENT_OPEN');
    // a report entry: deferred writes are settled first, outside sampling (the ledger refuses a nested one).
    if(this.ledger?.stage3A===true)this.ledger.settle();
    const rows:Array<Readonly<{owner:string;entries:number;indexBytes:number;descriptorBytes:number}>>=[];
    const add=(owner:string,entries:number,indexBytes:number,descriptorBytes=0)=>{
      require([entries,indexBytes,descriptorBytes].every(n=>Number.isSafeInteger(n)&&n>=0),'ENTITY_INDEX_COUNT');
      rows.push(Object.freeze({owner,entries,indexBytes,descriptorBytes}));
    };
    add('logicalLookup',this.index.lookup.size,this.index.lookup.allocatedBytes,this.index.rows.allocatedBytes);
    add('logicalOrder',this.index.order.size,this.index.order.allocatedBytes);
    if(this.canonicalStamps!==undefined)add('canonicalOrder',this.canonicalStamps.size,this.canonicalStamps.allocatedBytes);
    add('budgetPeriods',this.selector.tree.size,this.selector.tree.allocatedBytes);
    add('admissionFacts',this.factRows.size,this.factRows.lookup.allocatedBytes,this.factRows.keyRows.allocatedBytes+this.factRows.valueRows.allocatedBytes);
    const seen=new Set<SourceIntentIndex>();
    const source=(name:string,value:SourceIntentIndex)=>{if(seen.has(value))return;seen.add(value);add(name,value.size,value.lookup.allocatedBytes,value.rows.allocatedBytes);};
    source('logicalCounts',this.index.counts.backing);const pendingBacking=this.index.pending.inventoryBacking;if(pendingBacking===undefined)add('logicalPending',0,0,0);else source('logicalPending',pendingBacking);source('foreign',this.foreignIndex);source('packedGenerations',this.packedItemGenerations);
    source('dutySources',this.dutySources);source('obligationSources',this.obligationSources);source('anchors',this.anchorList.backing);
    if(this.outcomeReferences)source('outcomeReferences',this.outcomeReferences.workFileBacking());
    if(this.evidencePositions){let i=0;for(const backing of this.evidencePositions.workFileBackings())source('evidence:'+i++,backing);}
    const totals=rows.reduce((a,r)=>({entries:a.entries+r.entries,indexBytes:a.indexBytes+r.indexBytes,descriptorBytes:a.descriptorBytes+r.descriptorBytes}),{entries:0,indexBytes:0,descriptorBytes:0});
    require(Object.values(totals).every(n=>Number.isSafeInteger(n)&&n>=0),'ENTITY_INDEX_COUNT');
    return Object.freeze({scope:'REGISTERED_SECONDARY_INDEX_ALLOCATIONS' as const,complete:false as const,rows:Object.freeze(rows),totals:Object.freeze(totals),limitations:Object.freeze(['Canonical primary and event-id indexes are separate','JS secondary maps and event-kind entry bounds still require reconciliation','Descriptor buffers are not index slots'])});
  }
  /** Physical index census, not the SPEC X total: canonical primary and additional logical indexes stay separate. */
  indexEntryCensus(){
    this.assertReadableMetadata();
    const evidence=this.evidencePositions?.entryCounts();
    const values={canonicalPrimaryEntries:this.store.metrics().nonEventRecords!,logicalLookup:this.index.lookup.size,logicalOrder:this.index.order.size,logicalDescriptorRows:this.index.rows.activeCount,logicalDescriptorAllocatedBytes:this.index.rows.allocatedBytes,
      logicalNamespaceCountEntries:this.index.counts.size,logicalPendingEntries:this.index.pending.size,budgetPeriods:this.selector.tree.size,foreignKeys:this.foreignIndex.size,
      packedGenerations:this.packedItemGenerations.size,dutySourceKeys:this.dutySources.size,
      obligationSourceKeys:this.obligationSources.size,admissionFactPairs:this.factRows.size,
      admissionFacts:this.factRows.entryCount,evidenceKeys:evidence?.entries??0,
      evidenceIndexInstances:evidence?.indexes??0,outcomeReferenceKeys:this.outcomeReferences?.metrics().entries??0};
    require(Object.values(values).every(n=>Number.isSafeInteger(n)&&n>=0),'ENTITY_INDEX_COUNT');
    return Object.freeze({scope:'PHYSICAL_INDEX_CENSUS' as const,complete:false as const,values:Object.freeze(values),
      limitations:Object.freeze(['Logical lookup/order and their descriptors are additional to the canonical primary record index; do not omit or collapse their allocation','Event-kind bounds and remaining secondary ownership require reconciliation'])});
  }
  metrics() { if(this.ledger?.stage3A===true)this.ledger.settle(); return { ...this.frame.counts(), verifiedColdHydrations: this.hydrationCalls, acceptedEvents: this.acceptedEvents, rejectedEvents: this.rejectedEvents,
    eventDirtyEntities: this.dirty.size, eventNewbornEntities: this.births.size, logicalIndexEntries: this.index.entries, logicalIndex: this.index.metrics(), budgetSelectorEntries: this.selector.tree.size, budgetSelectorAllocatedBytes: this.selector.tree.allocatedBytes,budgetSelector:this.selector.metrics(),
    budgetRangeRows: this.rangeRows, budgetRangeActive: this.rangeActive, budgetRangePeak: this.rangePeak, newbornBodyBytesPeak: this.birthBodyBytesPeak,
    pagedCapacityLedger:{intents:this.index.size("capacityIntents"),duties:this.index.size("capacityDuties"),obligations:this.index.size("capacityObligations"),quotaDuties:this.index.size("capacityDutyQuota"),residentPerJobMaps:false,sameOwnerFrame:true,maxTypesPerIntent:CAPACITY_LIFECYCLE_TYPES.length,marksUseExistingLogicalIndex:true},
    pagedRemainingBodies:{successionRules:this.index.size("successionRules"),fields:Object.fromEntries(Object.keys(storedRoutes).map(field=>[field,this.index.size(field)])),residentWholeBodyMaps:false,sameOwnerFrame:true,secondaryIndexesRemainResident:true,relayMembershipUsesLogicalIndex:true},
    pagedReceiptFamily:{receipts:this.index.size("receipts"),residentWholeBodyMap:false,sameOwnerFrame:true,sourceIntentReceiptIndexStillUnimplemented:false,scalarCountRefsRemainResident:true},
    pagedReconciliationFamily:{observations:this.index.size("reconciliationObservations"),cursors:this.index.size("reconciliationCursors"),residentWholeBodyMaps:false,sameOwnerFrame:true,secondaryObservationRefIndexRemainsResident:true},
    pagedObligationFamily:{obligations:this.index.size("obligations"),residentWholeBodyMap:false,sameCanonicalObligationCell:true,sameOwnerFrame:true,sourceIntentScalarIndexRemainsResident:false,sourceIntentIndexEntries:this.state.obligationIdsBySourceIntent.size},
    pagedDutyFamily:{duties:this.index.size("duties"),reviews:this.index.size("dutyReviews"),policies:this.index.size("dutyPolicies"),dispositions:this.index.size("dutyDispositions"),residentWholeBodyMaps:false,sameCanonicalDutyCell:true,sameOwnerFrame:true,sourceIntentScalarIndexRemainsResident:false,sourceIntentIndexEntries:this.state.attemptDutyIdsBySourceIntent.size},
    pagedIntentLifecycle:{consumptions:this.index.size("intentConsumptions"),outcomeStates:this.index.size("intentOutcomeStates"),observations:this.index.size("outcomeObservations"),residentWholeMaps:false,sharesIntentCell:true,outcomeRecordRefsRemainResident:false},
    pagedNonceRecords:{logicalEntries:this.index.size("nonceRecords"),residentWholeMap:false},pagedDeclarationPositions:{logicalEntries:this.index.size("declarationPositions"),residentWholeMap:false,sharesIntentCell:true},auxiliaryFactEntries: this.factRows.entryCount, auxiliaryFileBytes: this.factFile.length, auxiliaryFactIndex:this.factRows.metrics(),
    outcomeReferenceBacking:this.outcomeReferences?.metrics(),
    projectionHashBacking:this.projectionHashBacking.metrics(),
    shadowHashBacking:this.shadowHashBacking?.metrics(),shadowEventBacking:this.shadowEventBacking?.metrics(),eventPayloadBacking:this.eventPayloads.metrics(),privateMemoryLedger:this.ledger.snapshot(),compact: this.store.metrics(), knownRootMemo:this.rootMemo.metrics(),scopedReadPins:this.readPinCounts(),canonicalRecordBacking: {retainedEntryBodyObjects:this.readPinCounts().canonical,eventHashAndLeafAllocatedBytes:this.eventRecords.allocatedBytes,undo:this.undoRecords.metrics()}, stopped: this.stopped }; }
  /** 3A commit 19 (Coordinator, 18 Nov; follows Astra 20261118T112348Z): the frame, five, eventRecords and selector closes run
   * in the same per-component attempts as every other component, so a throw there no longer skips the later components
   * or the ledger close; errors keep their order under ENTITY_CLOSE_FAILED. A stage-3A ledger is marked failed before it
   * closes. The option-off LogicalIndex.close() still stops at its first failing release (ruling D7).
   * 3A commit 21 (Coordinator ruling C, D7): on other ledgers the caller sees the error it saw before 3A: the first error
   * of these four closes is thrown bare (later errors are not attached; the drain still runs); without one, the
   * component errors are thrown under ENTITY_CLOSE_FAILED as before.
   * 3A commit 22 (Astra 20261118T123230Z): on a stage-3A ledger with component errors, an error from the later clears,
   * ledger close or sample is attached to the ENTITY_CLOSE_FAILED aggregate (cleanupErrors), which stays primary; with no
   * component error the ledger's own error is thrown as before. */
  close() { if (this.closed) return; if (this.ledger.stage3A) { this.#closeStage3A(); return; } this.closed = true; let failed=false;let primary:unknown;try { const errors: unknown[] = []; for (const x of [this.foreignIndex,this.store,...(this.evidencePositions?[this.evidencePositions]:[]),this.anchorList,this.packedItemGenerations,this.dutySources,this.obligationSources, this.factFile, this.factRows, this.index, this.undoRecords,this.rootMemo,this.eventPayloads,this.projectionHashBacking,...(this.outcomeReferences===undefined?[]:[this.outcomeReferences]),...(this.shadowHashBacking===undefined?[]:[this.shadowHashBacking]),...(this.shadowEventBacking===undefined?[]:[this.shadowEventBacking])]) try { x.close(); } catch (e) { errors.push(e); } let late:{error:unknown}|undefined; for (const x of [this.frame,this.five,this.eventRecords,this.selector]) try { x.close(); } catch (e) { errors.push(e); late??={error:e}; } const finish=()=>{this.dirty.clear();this.births.clear();this.actors.clear();this.pendingFacts.clear();this.clearReadPins();finalizeLedger(this);}; if(late!==undefined){try{finish();}catch{/* ruling C: before 3A this step did not run after such a throw; its error is not attached */}throw late.error;} finish();if (errors.length) throw new AggregateError(errors, "ENTITY_CLOSE_FAILED"); } catch(error) {failed=true;primary=error;} try {this.releaseOwnedWorkParent();} catch(cleanup) {if(failed)throw new AggregateError([primary,cleanup],"ENTITY_CLOSE_AND_PARENT_CLEANUP_FAILED",{cause:primary});throw cleanup;} if(failed)throw primary; }
  /** Stage-3A close (commits 19 and 22 as above; 3A item 3: errors kept from an earlier failed rejection come first).
   * 3A item 5 (review 3A-01; PSEUDOCODE-06 A2 close and B1: the final close/end check is on the owner after all its active
   * work): the ledger is finalized LAST, after every fallible duty including the owned work-parent removal; any earlier
   * error poisons it first, so it can never record ELIGIBLE before a later failure (ENOTEMPTY, say). Shapes: the component
   * errors stay ENTITY_CLOSE_FAILED; a parent-removal error joins them as ENTITY_CLOSE_AND_PARENT_CLEANUP_FAILED, as before;
   * an error of the clears or of the ledger's own close or sample is attached to that error (or thrown alone). */
  #closeStage3A() {
    this.closed = true; const errors: unknown[] = [...this.#deferred];
    for (const x of [this.foreignIndex,this.store,...(this.canonicalStamps?[this.canonicalStamps]:[]),...(this.evidencePositions?[this.evidencePositions]:[]),this.anchorList,this.packedItemGenerations,this.dutySources,this.obligationSources, this.factFile, this.factRows, this.index, this.undoRecords,this.rootMemo,this.eventPayloads,this.projectionHashBacking,...(this.outcomeReferences===undefined?[]:[this.outcomeReferences]),...(this.shadowHashBacking===undefined?[]:[this.shadowHashBacking]),...(this.shadowEventBacking===undefined?[]:[this.shadowEventBacking])]) try { x.close(); } catch (e) { errors.push(e); }
    for (const x of [this.frame,this.five,this.eventRecords,this.selector]) try { x.close(); } catch (e) { errors.push(e); }
    if (errors.length !== 0) this.ledger.poison();
    let top: {value: unknown} | undefined = errors.length !== 0 ? {value: new AggregateError(errors, "ENTITY_CLOSE_FAILED")} : undefined;
    const attach = (error: unknown) => { if (top === undefined) { top = {value: error}; return; } try { throwWithCleanup(top.value, [error], "ENTITY_CLOSE_FAILED"); } catch (thrown) { top = {value: thrown}; } };
    try { this.dirty.clear(); this.births.clear(); this.actors.clear(); this.pendingFacts.clear(); this.clearReadPins(); } catch (e) { attach(e); }
    try { this.releaseOwnedWorkParent(); } catch (cleanup) { top = top === undefined ? {value: cleanup} : {value: new AggregateError([top.value, cleanup], "ENTITY_CLOSE_AND_PARENT_CLEANUP_FAILED", {cause: top.value})}; }
    if (top !== undefined) this.ledger.poison();
    try { finalizeLedger(this); } catch (e) { attach(e); }
    if (top !== undefined) throw top.value;
  }
}

/** The runtime's last ledger step (one shared site: the pinned sample() call sites stay as before). A plain function, not a
 * private method: tests build a runtime without its constructor (entity-runtime-owned-parent-close). */
function finalizeLedger(runtime: EntityRuntime): void { if (!runtime.keepMemoryLedgerOpen) runtime.ledger.close(); else runtime.ledger.sample(); }

export function installEntityRuntime(state: MutableReplayState,options:EntityRuntimeOptions={}): MutableReplayState {
  if (!isFormat2(state.format)) return state; // SPEC3.11 ordinary legacy path stays ordinary.
  // Reinstallation must not replace or dispose a runtime a caller still owns.
  if(runtimes.has(state))return state;
  const runtime = new EntityRuntime(state,options);
  try {
  // This secondary join reads one authenticated row, never pins every nonce during actor iteration.
  runtime.nonceLookup = (actor, nonce) => {
    const key=hashCanonical([actor,nonce],"sha256");if(!runtime.index.has("nonceRecords",key))return undefined;
    const pending=runtime.dirty.get(keyOf("nonce",key));const row=pending===undefined?runtime.store.get("nonce",key):pending.slots.value as Rec|undefined;
    require(row!==undefined&&row.actorId===actor&&row.nonce===nonce&&typeof row.intentId==="string","NONCE_SELECTOR_MISMATCH");return row!.intentId as string;
  };
  for(const field of ["principals","agents","roles","tenures","runtimeSessions","reservedAgentIds","currentTenureIdsByAgent","credentialAddressKeysByAgent","runtimeSessionIdsByAgent","credentialKeyIds"] as const){
    const value=runtime.five[field];(state as unknown as Record<string,unknown>)[field]=value;fiveViews.set(value,{runtime,field});
  }
  require(state.attemptDutyIdsBySourceIntent.size===0&&state.obligationIdsBySourceIntent.size===0,"SOURCE_INDEX_REQUIRES_EMPTY_STATE");
  state.attemptDutyIdsBySourceIntent=runtime.dutySources;state.obligationIdsBySourceIntent=runtime.obligationSources;views.add(runtime.dutySources);views.add(runtime.obligationSources);
  require(state.relayOpen.size===0&&state.relayRecovered.size===0,"RELAY_MEMBERSHIP_REQUIRES_EMPTY_STATE");state.relayOpen=new IndexedRelaySet(runtime,"relayOpen");state.relayRecovered=new IndexedRelaySet(runtime,"relayRecovered");
  runtime.outcomeReferences=new OutcomeReferenceMap(runtime,state.recordRefs);state.recordRefs=runtime.outcomeReferences;
  state.intentDeclarations = new EntityMap<IntentDeclarationRecord>(runtime, "declarations", "intent", "declaration");
  state.declarationPositions = new EntityMap<number>(runtime, "declarationPositions", "intent", "declarationPosition");
  state.nonceRecords = new EntityMap<NonceRecord>(runtime, "nonceRecords", "nonce", "value");
  state.intentAdmissions = new EntityMap<IntentAdmissionRecord>(runtime, "admissions", "intent", "admission");
  state.intentConsumptions = new EntityMap<NonNullable<ReturnType<MutableReplayState["intentConsumptions"]["get"]>>>(runtime,"intentConsumptions","intent","consumption");
  state.intentOutcomeStates = new EntityMap<NonNullable<ReturnType<MutableReplayState["intentOutcomeStates"]["get"]>>>(runtime,"intentOutcomeStates","intent","outcomes");
  state.outcomeObservations = new EntityMap<NonNullable<ReturnType<MutableReplayState["outcomeObservations"]["get"]>>>(runtime,"outcomeObservations","intent","observations");
  require(state.reconciliationObservations.size===0&&state.reconciliationCursors.size===0,"RECONCILIATION_BACKING_REQUIRES_EMPTY_STATE");
  state.reconciliationObservations=new EntityMap<Rec>(runtime,"reconciliationObservations","observation","value");
  state.reconciliationCursors=new EntityMap<Rec>(runtime,"reconciliationCursors","reconciliation-cursor","value");
  require(state.receiptCommitments.size===0,"RECEIPT_BACKING_REQUIRES_EMPTY_STATE");
  state.receiptCommitments=new EntityMap<NonNullable<ReturnType<MutableReplayState["receiptCommitments"]["get"]>>>(runtime,"receipts","receipt","value");
  require(state.successionRules.size===0,"SUCCESSION_BACKING_REQUIRES_EMPTY_STATE");
  for(const field of Object.keys(storedRoutes))require((state as unknown as Record<string,Map<string,unknown>>)[field]!.size===0,"REMAINING_BODY_BACKING_REQUIRES_EMPTY_STATE");
  for(const field of ["capacityIntents","capacityDuties","capacityObligations","capacityDutyQuota"] as const)require(state[field].size===0,"CAPACITY_BACKING_REQUIRES_EMPTY_STATE");
  state.capacityIntents=new CapacityIntentMap(runtime);
  state.capacityDuties=new EntityMap(runtime,"capacityDuties","duty","capacitySource");
  state.capacityObligations=new EntityMap(runtime,"capacityObligations","obligation","capacitySource");
  state.capacityDutyQuota=new EntityMap(runtime,"capacityDutyQuota","duty","capacityQuota");
  state.successionRules=new EntityMap<NonNullable<ReturnType<MutableReplayState["successionRules"]["get"]>>>(runtime,"successionRules","succession","value");
  for(const [field,kind]of Object.entries(storedRoutes))(state as unknown as Record<string,unknown>)[field]=new EntityMap<Rec>(runtime,field,kind,"value");
  state.obligations=new EntityMap<NonNullable<ReturnType<MutableReplayState["obligations"]["get"]>>>(runtime,"obligations","obligation","value");
  state.attemptDuties=new EntityMap<NonNullable<ReturnType<MutableReplayState["attemptDuties"]["get"]>>>(runtime,"duties","duty","value");
  state.attemptDutyReviews=new EntityMap<NonNullable<ReturnType<MutableReplayState["attemptDutyReviews"]["get"]>>>(runtime,"dutyReviews","duty","dutyReviews");
  state.attemptDutyPolicies=new EntityMap<NonNullable<ReturnType<MutableReplayState["attemptDutyPolicies"]["get"]>>>(runtime,"dutyPolicies","duty","dutyPolicy");
  state.attemptDutyDispositions=new EntityMap<NonNullable<ReturnType<MutableReplayState["attemptDutyDispositions"]["get"]>>>(runtime,"dutyDispositions","duty","dutyDispositions");
  state.usageCounters = new EntityMap<UsageCounter>(runtime, "usage", "usage", "value", false);
  state.nonceReservationsByActor = new ActorMap(runtime);
  const budgetMap = new EntityMap<Rec>(runtime, "budgetUsage", "budgetUsage", "value", false);
  const rangeView = createBudgetUsageRangeView({
    get size() { return budgetMap.size; }, get selectorEntryCount() { return runtime.selector.tree.size; },
    has: key => budgetMap.has(key), get: key => budgetMap.get(key) as BudgetUsageRecord | undefined,
    set: (key, record) => { budgetMap.set(key, record); runtime.selector.add(record.budgetId, record.periodIndex); },
    delete: key => { const record = budgetMap.get(key) as BudgetUsageRecord | undefined; if (record === undefined) return false; runtime.selector.delete(record.budgetId, record.periodIndex); return budgetMap.delete(key); },
    clear: () => { for (const key of runtime.index.keys("budgetUsage")) { const record = budgetMap.get(key) as BudgetUsageRecord; runtime.selector.delete(record.budgetId, record.periodIndex); budgetMap.delete(key); } },
    range: (id, from, to) => runtime.budgetRange(id, from, to),
  });
  views.add(rangeView); state.budgetUsage = rangeView;
  runtimes.set(state,runtime); // Publish only a complete installation.
  return state;
  } catch(primary) {
    try{runtime.close();}catch(error){throw new AggregateError([primary,error],"ENTITY_INSTALLATION_AND_CLOSE_FAILED");}
    throw primary;
  }
}
export { entityRuntime } from "./entity-runtime-registry.ts";
export const isEntityMap = (value: unknown): value is Map<unknown, unknown> => typeof value === "object" && value !== null && views.has(value);

/** Fork-only delta preserves private range dispatch; no whole historical keys/records are copied or base-written. */
export function forkEntityBudget(base: Map<string, Rec>): Map<string, Rec> {
  const own = new Map<string, BudgetUsageRecord>(), removed = new Set<string>();
  const has = (key: string) => !removed.has(key) && (own.has(key) || base.has(key));
  const count = () => { let n = base.size; for (const key of removed) if (base.has(key)) n--; for (const key of own.keys()) if (!base.has(key)) n++; return n; };
  const view = createBudgetUsageRangeView({ get size() { return count(); }, get selectorEntryCount() { return count(); }, has,
    get: key => has(key) ? own.get(key) ?? base.get(key) as BudgetUsageRecord : undefined,
    set: (key, value) => { removed.delete(key); own.set(key, value); }, delete: key => { const found = has(key); own.delete(key); removed.add(key); return found; },
    range: function* (id, from, to) {
      const additions = [...own.values()].filter(r => r.budgetId === id && r.periodIndex >= from && r.periodIndex < to).sort((a, b) => a.periodIndex - b.periodIndex);
      let at = 0; const source = budgetPeriodRangeRows(base, id, from, to); require(source !== undefined, "FORK_RANGE_BASE_REQUIRED");
      for (const record of source!) {
        while (at < additions.length && additions[at]!.periodIndex < record.periodIndex) { const next = additions[at++]!; yield { key: `${id}/${next.periodIndex}`, record: next }; }
        const key = `${id}/${record.periodIndex}`;
        if (at < additions.length && additions[at]!.periodIndex === record.periodIndex) at++;
        if (!removed.has(key)) yield { key, record: own.get(key) ?? record };
      }
      while (at < additions.length) { const record = additions[at++]!; yield { key: `${id}/${record.periodIndex}`, record }; }
    },
  });
  views.add(view); return view;
}

/** Matching private field COW bundle; no base cache get/pin or owner population copy. */
export function forkFiveEntityField(value:unknown):unknown|undefined {
  const row=typeof value==='object'&&value!==null?fiveViews.get(value):undefined;
  if(row===undefined)return undefined;
  const bundle=row.runtime.five.forkFields();return bundle[row.field as keyof typeof bundle];
}
