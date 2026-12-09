/** Pending logical changes retain insertion order. During replay, admission uses the
 * ledger's current staging balance. A checked file takes over when the next row and
 * publication workspace cannot coexist. Direct users without a record-size basis
 * keep the original bounded-map contract. */
import {RecordStoreError,type WorkFile} from './s1/work-file.ts';
import {SourceIntentIndex} from './source-intent-index.ts';
import {BackingVersion,CompositeBackingVersion} from './backing-version.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
export type PendingLogicalRow={name:string;key:string;present:boolean;wasPresent:boolean;sequence:number};
export const PENDING_ROWS=4096,PENDING_UNITS=524288;
/** The head row check (entity-runtime PendingLogicalRows.decode): LOGICAL_DELTA_PACKET. */
export function checkPendingRow(row:unknown):PendingLogicalRow{const r=row as PendingLogicalRow;if(!(r!==null&&typeof r==='object'&&typeof r.name==='string'&&typeof r.key==='string'&&typeof r.present==='boolean'&&typeof r.wasPresent==='boolean'&&Number.isSafeInteger(r.sequence)&&r.sequence>=-1))throw new Error('LOGICAL_DELTA_PACKET');return r;}
const decode=(raw:string):PendingLogicalRow=>checkPendingRow(JSON.parse(raw));
/** cost(k,row) = k.length + row.name.length + row.key.length (UTF-16 units). */
export const pendingRowCost=(k:string,row:PendingLogicalRow):number=>k.length+row.name.length+row.key.length;
export class PendingLogicalMap {
 readonly #tempParent:string;readonly #ledger:OwnerMemoryLedger;
 readonly #rows=new Map<string,PendingLogicalRow>();#units=0;#visiting=0;
 #compact=false;#closed=false;
 /** 3A item 3 (review 3A-01; PSEUDOCODE-06 common custody: "Check sticky state on ordinary entry and iterator resume"): the
  * first failure of this structure (a failed spill, a failed operation on the installed spill, a failed retirement) is
  * kept by a presence record; every later read or write (has, get, set, delete, values and their resumes, the spill's own
  * read and write guards) rethrows that same value. Disposal (clear, close) still runs and reports only its own errors.
  * size stays a plain count (no read of a row or of the spill's files). */
 #failure:{value:unknown}|undefined;
 #checkFailure(){const f=this.#failure;if(f!==undefined)throw f.value;}
 #check(){if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');this.#checkFailure();}
 /** While a retirement disposes of the spill (finishing its open iterators), the spill's own guards do not refuse. */
 #retiring=false;
 #fail(error:unknown){if(this.#failure===undefined)this.#failure={value:error};this.#ledger.poison();}
 /** The first failure (a presence record), for the owner that rejects the event (entity-runtime reject). */
 get failure():{readonly value:unknown}|undefined{return this.#failure;}
 #onSpill<T>(operation:()=>T):T{try{return operation();}catch(error){this.#fail(error);throw error;}}
 #installed:SourceIntentIndex|undefined;
 /** Registration-owned identity counter: moves (and moves the change epoch) at publication and at retirement. */
 readonly #identity=new BackingVersion();readonly #version=new CompositeBackingVersion();
 readonly #open=new Set<Iterator<unknown>>();
 /** Test-visible progress, never product output: 'copy' while rows are copied, 'overlap' at the complete-overlap sample,
  * 'installed' from publication to retirement; and the number of spills and retirements. */
 spillPhase:'none'|'copy'|'overlap'|'installed'='none';spills=0;retirements=0;
 constructor(tempParent:string,ledger:OwnerMemoryLedger){this.#tempParent=tempParent;this.#ledger=ledger;}
 /** The installed spill, if any. */
 get installed():SourceIntentIndex|undefined{return this.#installed;}
 get size(){const s=this.#installed;return s===undefined?this.#rows.size:s.lookup.size;} // 3A item 3: a plain count (the spill's guard is not run)
 /** UTF-16 units held in the map (the sum of its rows' costs); zero while a spill is installed. */
 get units(){return this.#units;}
 /** The staging text bound: twice the units. */
 get textBytes(){return 2*(this.#units+this.#visiting);}
 has(k:string){if(this.#compact)return this.get(k)!==undefined;this.#checkFailure();const s=this.#installed;return s===undefined?this.#rows.has(k):this.#onSpill(()=>s.has(k));}
 #store(index:SourceIntentIndex,k:string|undefined,row:PendingLogicalRow) {
  if (!this.#compact) { index.set(k!,JSON.stringify(row)); return; }
  // The checked packet stores the unescaped fields and a short flags/sequence value.
  const flags = (row.present ? 1 : 0) + (row.wasPresent ? 2 : 0);
  const value = flags + '/' + row.sequence;
  this.#ledger.withScratch(value, [], () => index.pair(row.name,row.key,'set',value), 'staging');
 }
 #decode(name:string,key:string,value:string) {
  const flags = Number(value[0]), sequence = Number(value.slice(2));
  return checkPendingRow({name,key,sequence,present:(flags&1)!==0,wasPresent:(flags&2)!==0});
 }
 getFields(name:string,key:string):PendingLogicalRow|undefined{
  this.#checkFailure();
  if(!this.#compact){
   if(!this.#installed && !this.#rows.size)return undefined;
   if(this.#ledger.stagingCap===undefined)return this.get(JSON.stringify([name,key]));
   if(this.#installed){
    for(const row of this.values())if(row.name===name && row.key===key)return row;
    return undefined;
   }
   // The budgeted in-memory set is small. Compare the original fields directly,
   // avoiding both a second representation of the key and a per-read scope.
   for(const row of this.#rows.values())if(row.name===name && row.key===key)return row;
   return undefined;
  }
  const flags=this.#onSpill(()=>this.#installed!.pair(name,key,'get'));
  return flags===undefined?undefined:this.#decode(name,key,flags);
 }
 get(k:string):PendingLogicalRow|undefined{
  this.#checkFailure();
  if(this.#compact){const [name,key]=JSON.parse(k);return this.getFields(name,key);}
  const s=this.#installed;
  if(s===undefined)return this.#rows.get(k);
  return this.#onSpill(()=>{const raw=s.get(k);return raw===undefined?undefined:decode(raw);});
 }
 setFields(row:PendingLogicalRow):void{
  this.#check();
  if(this.#compact){this.#writeSpilled(this.#installed!,undefined,row);return;}
  this.set(JSON.stringify([row.name,row.key]),row);
 }
 deleteFields(name:string,key:string):boolean{
  this.#checkFailure();
  if(!this.#compact){
   const lookup=JSON.stringify([name,key]);
   return this.#ledger.stagingCap===undefined?this.delete(lookup):
    this.#ledger.withScratch(lookup,[],()=>this.delete(lookup),'staging');
  }
  return this.#onSpill(()=>this.#installed!.pair(name,key,'delete')!==undefined);
 }
 /** Before constructing a new lookup spelling, release existing rows if the
  * incoming working row and the copy workspace could exceed the live budget.
  * JSON.stringify adds at most six units per input unit and seven delimiters. */
 prepareWrite(name: string, key: string): void {
  if (this.#installed || this.#ledger.stagingCap === undefined) return;
  const upper = 2 * (7 + 7 * (name.length + key.length));
  if (upper + 40 > this.#ledger.stagingRoom()) {
   this.#compact = true;
   this.#spill();
  }
 }
 #writeSpilled(index: SourceIntentIndex, k: string|undefined, row: PendingLogicalRow) {
  const active = this.#compact ? row.name.length + row.key.length + (k?.length ?? 0) : 0;
  this.#visiting += active;
  try { this.#onSpill(() => this.#store(index,k,row)); }
  finally { this.#visiting -= active; }
 }
 set(k:string,row:PendingLogicalRow):this{
  this.#check();if(typeof k!=='string')throw Error('SOURCE_INDEX_STRING_REQUIRED');const r=checkPendingRow(row);
  const installed=this.#installed;if(installed!==undefined){this.#writeSpilled(installed,k,r);return this;}
  const old=this.#rows.get(k),next=this.#units+pendingRowCost(k,r)-(old===undefined?0:pendingRowCost(k,old));
  const cap = this.#ledger.stagingCap;
  // Leave one body length for the next record’s lookup or streamed write.
  // The record writer measures and streams when its full UTF-16 text cannot fit.
  // The resident map has no typed backing. Every other live store and scope
  // is included in stagingRoom, including the row currently being published.
  const fits = cap === undefined ? next<=PENDING_UNITS&&(old!==undefined||this.#rows.size<PENDING_ROWS)
    : 2 * (next - this.#units) + cap / 3 <= this.#ledger.stagingRoom();
  if(fits){this.#rows.set(k,Object.freeze({name:r.name,key:r.key,present:r.present,wasPresent:r.wasPresent,sequence:r.sequence}));this.#units=next;return this;}
  // The first operation that would exceed either bound: spill first, then this row goes straight to the spill.
  this.#compact = cap !== undefined;
  const incoming = this.#compact ? pendingRowCost(k,r) : 0;
  this.#visiting += incoming;
  try { this.#spill(); this.#onSpill(() => this.#store(this.#installed!,k,r)); }
  finally { this.#visiting -= incoming; }
  return this;
 }
 delete(k:string):boolean{this.#checkFailure();if(this.#compact){const [name,key]=JSON.parse(k);return this.deleteFields(name,key);}const s=this.#installed;if(s!==undefined)return this.#onSpill(()=>s.delete(k));const old=this.#rows.get(k);if(old===undefined)return false;this.#rows.delete(k);this.#units-=pendingRowCost(k,old);return true;}
 /** Removals precede insertions. Release each map entry and its lookup spelling
  * before advancing. Only rows that still need insertion retain their fields. */
 publish(remove: (row: PendingLogicalRow) => void, insert: (row: PendingLogicalRow, lookup?: string) => void): void {
  this.#check();
  if (this.#installed || this.#ledger.stagingCap === undefined) {
   for (const row of this.values()) if (row.wasPresent) remove(row);
   this.#forEachPending(insert);
   return;
  }
  let hasRemoval = false;
  for (const row of this.#rows.values()) if (row.wasPresent) { hasRemoval = true; break; }
  if (hasRemoval) this.#publishChanges(remove,insert);
  else this.#forEachPending(insert);
 }
 #publishChanges(remove: (row: PendingLogicalRow) => void, insert: (row: PendingLogicalRow) => void): void {
  const inserts = new Set<PendingLogicalRow>();
  let queuedUnits = 0;
  try {
   for (const [lookup,row] of this.#rows) {
    const cost = pendingRowCost(lookup,row), fields = row.name.length + row.key.length;
    this.#rows.delete(lookup);
    this.#units -= cost;
    if (row.present) { inserts.add(row); queuedUnits += fields; this.#units += fields; }
    // The active key and fields are live through removal. An insertion may
    // already own the very same row fields, which are counted once.
    if (row.wasPresent) {
     const active = row.present ? lookup.length : cost;
     this.#visiting += active;
     try { remove(row); } finally { this.#visiting -= active; }
    }
   }
   for (const row of inserts) {
    const fields = row.name.length + row.key.length;
    inserts.delete(row); queuedUnits -= fields; this.#units -= fields;
    this.#visiting += fields;
    try { insert(row); } finally { this.#visiting -= fields; }
   }
  } finally { this.#units -= queuedUnits; }
 }
 /** Transfer one row at a time to the publisher, retaining its charge through the callback. */
 #forEachPending(visit:(row:PendingLogicalRow, encoded?:string)=>void):void {
  this.#check();
  if(this.#installed!==undefined){
   if (!this.#compact) { for(const row of this.values())visit(row); return; }
   for (const row of this.#budgetedEntries(this.#installed)) visit(row);
   return;
  }
  for(const [encoded,row] of this.#rows) {
   this.#rows.delete(encoded);
   this.#visiting = pendingRowCost(encoded,row);
   this.#units -= this.#visiting;
   try { visit(row,encoded); } finally { this.#visiting = 0; }
  }
 }
 clear(){this.#retire();}
 *values():IterableIterator<PendingLogicalRow>{
  this.#checkFailure();const s=this.#installed;if(s===undefined){for(const row of this.#rows.values()){yield row;this.#checkFailure();}return;}
  // Review 3A-02 finding 4: an early return, a decode failure or a spill failure forwards the close to the spill's own
  // iterator (its finalizer releases the spill's iteration count, so compaction resumes); the iterator stays in custody until
  // that close is attempted, and a close error is attached to the primary (or, alone, is this structure's failure).
  if (this.#compact) {
   yield* this.#budgetedEntries(s);
   return;
  }
  const inner=s.values();this.#open.add(inner);let finished=false,failed=false,primary:unknown;
  try{for(;;){const step=this.#onSpill(()=>inner.next());if(step.done){finished=true;return;}yield decode(step.value);this.#checkFailure();}}
  catch(error){failed=true;primary=error;}
  finally{this.#open.delete(inner);
   if(!finished){let closeFailed=false,closeError:unknown;try{inner.return?.();}catch(error){closeFailed=true;closeError=error;}
    if(failed){if(closeFailed)throwWithCleanup(primary,[closeError],'LOGICAL_PENDING_ITERATOR_FAILED');throw primary;}
    if(closeFailed){this.#fail(closeError);throw closeError;}}}
 }
 /** A suspended file iterator owns the two fields and the flags in its checked packet.
  * Retirement closes the yielding iterator itself, releasing both the text and
  * the file iterator's compaction guard even on an early read exit. */
 #budgetedEntries(index: SourceIntentIndex): IterableIterator<PendingLogicalRow> {
  const owner = this;
  function* read(): IterableIterator<PendingLogicalRow> {
   const inner = index.pairs();
   try {
    for (;;) {
     const step = owner.#onSpill(() => inner.next());
     if (step.done) return;
     const [name,key,value] = step.value, row = owner.#decode(name,key,value);
     const units = name.length + key.length + value.length;
     owner.#visiting += units;
     try { owner.#ledger.currentStagingBytes(); yield row; }
     finally { owner.#visiting -= units; }
     owner.#checkFailure();
    }
   } finally { owner.#open.delete(iterator); owner.#onSpill(() => inner.return?.()); }
  }
  const iterator = read();
  this.#open.add(iterator);
  return iterator;
 }
 close(){this.#closed=true;this.#retire();}
 /** PSEUDOCODE-06 A3 spill(). The candidate owns its files from construction (a partly built index closes what it
  * acquired); the temporary provider shows its buffers to every sample while rows are copied, also while the map is still
  * charged; the complete overlap is sampled; publication bumps the identity before any later sample. On any fault the
  * owner is marked failed without a sample (3A note 01 question 5) and an unpublished candidate is closed once; the first
  * error stays primary, a close error is attached. A published candidate stays owned here until retirement. */
 #spill(){
  const ledger=this.#ledger;let candidate:SourceIntentIndex|undefined,published=false;
  const failed=()=>{if(published)ledger.refuse();else ledger.poison();},guard=()=>{if(!this.#retiring)this.#checkFailure();};
  this.spillPhase='copy';
  try{
   const c=candidate=new SourceIntentIndex(this.#tempParent,ledger,guard,guard,failed,undefined,{resident:false,paired:this.#compact});
   ledger.withProvider(()=>c.privateMemoryBuffers(),()=>{
    for(const [k,row] of this.#rows) {
     this.#store(c,k,row);
     // Once the checked file owns a budgeted row, drop its text before copying
     // the next. The ledger samples both source and destination through set().
     if (this.#compact) { this.#rows.delete(k); this.#units -= pendingRowCost(k,row); }
    }
    this.spillPhase='overlap';ledger.sample();
    this.#installed=c;published=true;this.#identity.bump();this.spillPhase='installed';this.spills++;
    this.#rows.clear();this.#units=0;
   },'tables');
  }catch(error){
   this.#fail(error);const cleanup:unknown[]=[];
   if(!published){this.spillPhase='none';if(candidate!==undefined)try{candidate.close();}catch(failure){cleanup.push(failure);}}
   throwWithCleanup(error,cleanup,'LOGICAL_PENDING_SPILL_FAILED');
  }
 }
 /** PSEUDOCODE-06 A3 retirePending(), 3A form: finish any open spill iterator, detach (the identity moves before any
  * sample), close the old spill directly and once; then the map is empty. A failure marks the owner failed; the first
  * error stays primary. */
 #retire(){
  const old=this.#installed;
  if(old===undefined){this.#rows.clear();this.#units=0;return;}
  const errors:unknown[]=[];this.#retiring=true;
  try{for(const it of [...this.#open])try{it.return?.();}catch(error){errors.push(error);}}finally{this.#retiring=false;}
  this.#open.clear();
  // 3A item 3 (review A5 row): the slot is detached, and the old spill stays in this local custody until its close is
  // attempted, also when the identity bump throws.
  this.#installed=undefined;this.#compact=false;try{this.#identity.bump();}catch(error){errors.push(error);}this.spillPhase='none';this.retirements++;
  try{old.close();}catch(error){errors.push(error);}
  this.#rows.clear();this.#units=0;
  if(errors.length!==0){this.#fail(errors[0]);throwWithCleanup(errors[0],errors.slice(1),'LOGICAL_PENDING_RETIRE_FAILED');}
 }
 /** Provider surface (entity-runtime LogicalIndex): the installed spill's buffers; the version composes the identity
  * counter, the installed index and its own version (its growth, lookup and row swaps, compaction). */
 get backingIdentity():object{return this.#installed??this;}
 get memoryBackingVersion():number{const s=this.#installed;return this.#version.read([this.#identity.value,s,s?.memoryBackingVersion]);}
 *privateMemoryBuffers():IterableIterator<Uint8Array>{const s=this.#installed;if(s!==undefined)yield* s.privateMemoryBuffers();}
 get inventoryBacking():SourceIntentIndex|undefined{return this.#installed;}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (the installed spill's files; none while the rows are in memory). */
 *workFiles():IterableIterator<WorkFile>{const s=this.#installed;if(s!==undefined)yield* s.workFiles();}
}
