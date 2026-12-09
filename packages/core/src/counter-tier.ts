/** Namespace counts of the logical index, kept off heap in a checked file index (SourceIntentIndex).
 * LogicalCounts is the file-backed class every ledger without the stage-3A option keeps (ruling D7): each get reads the
 * index and each set writes it.
 * CounterTier (stage-3A ledgers): a bounded table of recently used counts in front of the same index. A hit answers from
 * memory; a miss reads the index once (a checked load) and keeps the value, or its absence. Membership changes are written
 * through at once (a new name, a delete, and every change while an iterator is open), so the index always holds the same
 * names in the same insertion order as LogicalCounts would; only a changed value of a name already present waits in the
 * table (dirty) until its eviction or the next settle. The table holds at most COUNTER_ROWS names and COUNTER_UNITS UTF-16
 * units of names; a name longer than COUNTER_DIRECT_UNITS bypasses it. Its text is shown to the ledger under tables as twice
 * the units it holds, and is zero once closed. The first failure of a cold read or write (the index refuses, an I/O error,
 * a refused re-entry that escaped the write) is kept: every later operation, the size and an iterator's resume included,
 * rethrows that same value, and the ledger is poisoned. A public call made while the table writes or settles refuses
 * SOURCE_INDEX_MUTATION_DURING_READ. A value is held as the index stores it: String(-0) is "0", so -0 is held as 0. */
import {SourceIntentIndex} from './source-intent-index.ts';
import {RecordStoreError,type WorkFile} from './s1/work-file.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
const require=(ok:unknown,code:string):void=>{if(!ok)throw new Error(code);};
const decode=(value:string|undefined):number|undefined=>{if(value===undefined)return undefined;const count=Number(value);require(Number.isSafeInteger(count)&&count>=0,'LOGICAL_COUNT_VALUE');return count;};
/** Namespace counts can grow with actor-specific nonce maps; keep keys and values off heap. */
export class LogicalCounts {
 readonly backing:SourceIntentIndex;
 constructor(temp:string,ledger:OwnerMemoryLedger){this.backing=new SourceIntentIndex(temp,ledger,()=>{},()=>{},()=>ledger.refuse());}
 get size(){return this.backing.size;}
 get(key:string):number|undefined{const value=this.backing.get(key);if(value===undefined)return undefined;const count=Number(value);require(Number.isSafeInteger(count)&&count>=0,'LOGICAL_COUNT_VALUE');return count;}
 set(key:string,value:number){require(Number.isSafeInteger(value)&&value>=0,'LOGICAL_COUNT_VALUE');this.backing.set(key,String(value));return this;}
 delete(key:string){return this.backing.delete(key);}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its backing index). */
 *workFiles():IterableIterator<WorkFile>{yield* this.backing.workFiles();}
 *[Symbol.iterator]():IterableIterator<[string,number]>{for(const [key,value] of this.backing){const count=Number(value);require(Number.isSafeInteger(count)&&count>=0,'LOGICAL_COUNT_VALUE');yield [key,count];}}
 close(){this.backing.close();}
}
export const COUNTER_ROWS=4096,COUNTER_UNITS=262144,COUNTER_DIRECT_UNITS=4096;
type HotCount={value:number|undefined;dirty:boolean};
type OpenIterator={inner:Iterator<[string,string]>;finalized:boolean};
let textBounds=0;
export class CounterTier {
 readonly backing:SourceIntentIndex;
 readonly #ledger:OwnerMemoryLedger;
 /** Recently used names in least-recently-used-first order (a hit moves its name to the end). */
 readonly #hot=new Map<string,HotCount>();#units=0;#dirty=0;
 readonly #rows:number;readonly #maxUnits:number;
 #failure:{value:unknown}|undefined;#busy=false;#closed=false;
 readonly #open=new Set<OpenIterator>();
 #misses=0;#inserts=0;#updates=0;#evictions=0;#coldWrites=0;#settles=0;#settledRows=0;
 /** limits: the table's size, for tests only (rows 0: every name bypasses the table). Product callers pass none. */
 constructor(temp:string,ledger:OwnerMemoryLedger,limits?:Readonly<{rows:number;units:number}>){
  this.#ledger=ledger;this.#rows=limits?.rows??COUNTER_ROWS;this.#maxUnits=limits?.units??COUNTER_UNITS;
  require(Number.isSafeInteger(this.#rows)&&this.#rows>=0&&Number.isSafeInteger(this.#maxUnits)&&this.#maxUnits>=COUNTER_DIRECT_UNITS,'LOGICAL_COUNT_LIMITS');
  this.backing=new SourceIntentIndex(temp,ledger,()=>{},()=>{},()=>ledger.refuse());
  ledger.registerTextBound('logicalCountsText:'+(++textBounds),()=>2*this.#units,'tables');
  // the ledger settles this table before its seal points and at report entries (and finalizes its iterators before CLOSE).
  this.#unregister=ledger.registerSettle(this);
 }
 readonly #unregister:()=>void;
 #checkFailure(){const f=this.#failure;if(f!==undefined)throw f.value;}
 /** Every public entry: the kept failure first, then a live table, then no call from inside its own write or settle. */
 #guard(){this.#checkFailure();if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');if(this.#busy)throw new Error('SOURCE_INDEX_MUTATION_DURING_READ');}
 #fail(error:unknown):never{if(this.#failure===undefined)this.#failure={value:error};this.#ledger.poison();throw this.#failure.value;}
 /** One cold read or write of the index: public re-entry refuses meanwhile; any failure is kept and poisons the ledger. */
 #cold<T>(operation:()=>T):T{const was=this.#busy;this.#busy=true;try{return operation();}catch(error){return this.#fail(error);}finally{this.#busy=was;}}
 #write(name:string,value:number){this.#cold(()=>this.backing.set(name,String(value)));this.#coldWrites++;}
 #direct(name:string){return this.#rows===0||name.length>COUNTER_DIRECT_UNITS;}
 /** The table entry of a name: a hit moves it to the end; a miss reads the index once and keeps the value or its absence,
  * evicting the oldest entries first while the new one would not fit. */
 #entry(name:string):HotCount{
  const hit=this.#hot.get(name);if(hit!==undefined){this.#hot.delete(name);this.#hot.set(name,hit);return hit;}
  this.#misses++;const value=this.#cold(()=>decode(this.backing.get(name)));
  while(this.#hot.size!==0&&(this.#hot.size>=this.#rows||this.#units+name.length>this.#maxUnits))this.#evictOldest();
  const entry:HotCount={value,dirty:false};this.#hot.set(name,entry);this.#units+=name.length;return entry;
 }
 /** A dirty entry is written first and stays (dirty) when that write fails; it leaves the table only after it is clean. */
 #evictOldest(){
  const first=this.#hot.entries().next().value!;const [name,entry]=first;
  if(entry.dirty){this.#write(name,entry.value!);entry.dirty=false;this.#dirty--;}
  this.#hot.delete(name);this.#units-=name.length;this.#evictions++;
 }
 get size(){this.#guard();return this.backing.size;}
 get(name:string):number|undefined{this.#guard();if(this.#direct(name))return this.#cold(()=>decode(this.backing.get(name)));return this.#entry(name).value;}
 set(name:string,value:number):this{
  this.#guard();require(Number.isSafeInteger(value)&&value>=0,'LOGICAL_COUNT_VALUE');
  // the stored numeric form: the index keeps String(value), and String(-0) is "0".
  const stored=value===0?0:value;
  if(this.#direct(name)){this.#write(name,stored);return this;}
  const entry=this.#entry(name);
  if(entry.value===undefined||this.#open.size!==0){const inserted=entry.value===undefined;this.#write(name,stored);if(inserted)this.#inserts++;if(entry.dirty){entry.dirty=false;this.#dirty--;}entry.value=stored;return this;}
  if(entry.value!==stored){entry.value=stored;if(!entry.dirty){entry.dirty=true;this.#dirty++;}this.#updates++;}
  return this;
 }
 delete(name:string):boolean{
  this.#guard();if(this.#direct(name))return this.#cold(()=>this.backing.delete(name));
  const entry=this.#entry(name);if(entry.value===undefined)return false;
  this.#cold(()=>this.backing.delete(name));this.#coldWrites++;if(entry.dirty){entry.dirty=false;this.#dirty--;}entry.value=undefined;return true;
 }
 /** Writes every dirty value, in table order, without admitting, evicting or reordering anything; public calls refuse
  * meanwhile. The first failure stops it and is kept. */
 settle():void{
  this.#guard();this.#settles++;if(this.#dirty===0)return;
  this.#busy=true;
  try{for(const [name,entry] of this.#hot){if(!entry.dirty)continue;try{this.backing.set(name,String(entry.value));}catch(error){this.#fail(error);}entry.dirty=false;this.#dirty--;this.#coldWrites++;this.#settledRows++;}}
  finally{this.#busy=false;}
 }
 /** Settles, then iterates the index in its insertion order; every change while an iterator is open is written through. Each
  * resume is guarded; an iterator finalized by finalizeIterators refuses FACTS_CLOSED when resumed. An early exit closes the
  * index's iterator (which may compact it); a failed table never resumes or closes it, so no compaction runs for it. */
 *[Symbol.iterator]():IterableIterator<[string,number]>{
  this.settle();
  const record:OpenIterator={inner:this.backing.entries(),finalized:false};this.#open.add(record);let finished=false;
  try{
   for(;;){
    this.#guard();if(record.finalized)throw new RecordStoreError('FACTS_CLOSED');
    const step=this.#cold(()=>record.inner.next());if(step.done){finished=true;return;}
    const count=this.#cold(()=>decode(step.value[1]))!;yield [step.value[0],count];
   }
  }finally{
   this.#open.delete(record);
   if(!finished&&!record.finalized&&this.#failure===undefined&&!this.#closed){record.finalized=true;this.#cold(()=>record.inner.return?.());}
  }
 }
 /** Before the owner's CLOSE: every open iterator's index iterator is closed now (an index compaction may still run and be
  * verified), and those iterators can no longer resume. */
 finalizeIterators():void{
  this.#guard();
  for(const record of [...this.#open]){this.#open.delete(record);if(record.finalized)continue;record.finalized=true;this.#cold(()=>record.inner.return?.());}
 }
 /** For tests and receipts: the table's state and counters. */
 census(){return Object.freeze({entries:this.#hot.size,units:this.#units,textBytes:2*this.#units,dirty:this.#dirty,openIterators:this.#open.size,misses:this.#misses,inserts:this.#inserts,updates:this.#updates,evictions:this.#evictions,coldWrites:this.#coldWrites,settles:this.#settles,settledRows:this.#settledRows,failed:this.#failure!==undefined,closed:this.#closed});}
 /** The kept failure (a presence record). */
 get failure():{readonly value:unknown}|undefined{return this.#failure;}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its backing index). */
 *workFiles():IterableIterator<WorkFile>{yield* this.backing.workFiles();}
 /** Dirty values are dropped (nothing is written at close); the text goes to zero; open iterators are abandoned without
  * closing the index's iterators (no compaction runs at close); the index is closed once. */
 close():void{
  if(this.#closed)return;this.#closed=true;this.#unregister();
  this.#hot.clear();this.#units=0;this.#dirty=0;for(const record of this.#open)record.finalized=true;this.#open.clear();
  this.backing.close();
 }
}
