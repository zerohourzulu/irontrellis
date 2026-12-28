import {LEDGER} from '#test-seams';
import {ownSeam} from './seam-read.ts';
import {tellOperator} from './operator-output.ts';
import {writeSync} from 'node:fs';
import {dedicatedArray} from './staging-buffer.ts';
import {OwnerMemoryLedger,type BackingLine} from './owner-memory-ledger.ts';
import {PlannedRootTable} from './planned-root-table.ts';
import {BackingVersion} from './backing-version.ts';
/** Private synchronous descriptor bridge. No caller completion flags, State returned only to enclosing owner module. */
import {EngineError} from "./errors.ts";
import {createOrdinaryReplayState} from "./state.ts";
import type {MutableReplayState} from "./state.ts";
import {applyEvent,incompleteMigration} from "./replay.ts";
import {installEntityRuntime,entityRuntime} from "./entity-runtime.ts";
import {createHeldRecordChain} from "./hash.ts";
import {lineFormatOf,readFirstLine,parseLine,heldLineParser} from "./store.ts";
import {FORMAT2,scanHistory,SegmentedPositionTable} from "./s1/foundation.ts";
import type {Identity,ScannedLine} from "./s1/foundation.ts";
import type {WorkHooks,WorkFile} from "./s1/work-file.ts";
import {captureData} from "./input.ts";
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
/** Genuine private scalar inputs only. This is deliberately NOT memory/1. */
export type Format2MemoryInputs=Readonly<{
 schema:'irontrellis-private-format2-memory-inputs/1';complete:false;
 values:Readonly<{indexEntries?:number;events:number;stateRecords:number;admissions:number;historyBytes:number;migratedPrefixEvents:number;plannedPositions:number;residentPopulationBodyBytes:number;largestBody:number;eventCacheLineBytes:number;hydratedBodyBytes:number;pinnedBodyBytesPeak:number;workFileLiveBytes:number;workFileAppendedBytes:number;workFileLength:number;workFileCompactions:number}>;
 missing:readonly string[];
}>;
/** MEM-01 3C (C2): the private feature bit of the held event backing (PSEUDOCODE-06: "The three commands pass a private
 * options object down the existing owner construction path. Feature bits are off elsewhere."). Only the facts bridge
 * (history-facts-prepared-replay.ts) sets it, and it takes effect only on a stage-3A ledger: the three commands' ledger
 * (3A-R04, the gateway's openGatewayCoreFacts) and, since MR-145 (f20, the D7 reversal for library owners), the ledger the
 * library facts owners build when no ledger is given (history-facts-held-owner.ts, the gateway's inspect-history-facts.ts).
 * No package entry exports it, so sessions, the ordinary store, long-lived callers and option-off ledgers keep the spool
 * backing as before (RULINGS-07 Blind-8). */
export const HELD_EVENT_SOURCE:unique symbol=Symbol('irontrellis.heldEventSource');
const MISSING_MEMORY_FIELDS=Object.freeze(['indexEntries','tables','bodiesInMemory','buffers','staging','commandTables','commandListEntries','deterministicBound','maxRss']);
export type CombinedReplayOptions=Readonly<{memoryLedger?:OwnerMemoryLedger;plannedRoots?:Iterable<number>;chunkBytes?:number;storeOptions?:Readonly<{tempParent?:string;bodyBudgetBytes?:number;entityCacheBudgetBytes?:number;eventCacheEntries?:number;fault?:WorkHooks['fault']}>;[HELD_EVENT_SOURCE]?:true}>;
export function replayHeldWithCombinedOwner(fd:number,options:CombinedReplayOptions={}){
 // Optional scalar-only diagnostics. No event bodies, identifiers or paths;
 // failed diagnostic delivery must not change replay or canonical stdout.
 const progressEnabled=process.env['IRONTRELLIS_REPLAY_PROGRESS']==='1';
 const progressStart=progressEnabled?process.hrtime.bigint():0n;
 let progressEvents=0,nextProgressMs=60000;
 const progress=(phase:string,force=false)=>{
  if(!progressEnabled)return;
  const elapsedMs=Number(process.hrtime.bigint()-progressStart)/1e6;
  if(!force&&elapsedMs<nextProgressMs)return;
  nextProgressMs=elapsedMs+60000;
  try{tellOperator(JSON.stringify({schema:'irontrellis-replay-progress/1',phase,events:progressEvents,elapsedSeconds:Math.floor(elapsedMs/1000)})+'\n',line=>writeSync(2,line));}catch{}
 };
 progress('replay-start',true);
 const observeCommit=ownSeam(LEDGER,'commit');
 const testBudgets=ownSeam(LEDGER,'budgets');
 if(testBudgets!==undefined)options={...options,storeOptions:{...options.storeOptions,...testBudgets}};
 const planningLedger=options.memoryLedger??new OwnerMemoryLedger({stage3A:true});
 let planned=dedicatedArray(Float64Array,0),plannedCount=0;
 // Stage 1: every replacement of the planning array changes its counter.
 const plannedVersion=new BackingVersion(),setPlanned=(next:typeof planned)=>{planned=next;plannedVersion.bump();};
 planningLedger.registerCounted('plannedPositionConstruction',()=>[planned],()=>plannedVersion.value,'tables');
 const find=(p:number)=>{let lo=0,hi=plannedCount;while(lo<hi){const m=Math.floor((lo+hi)/2);if(planned[m]!<p)lo=m+1;else hi=m;}return lo;};
 let state:MutableReplayState|undefined;let runtime:ReturnType<typeof entityRuntime>;let reading=false;
 const withRead=<T>(operation:()=>T):T=>{if(runtime===undefined)throw new EngineError('READ_UNAVAILABLE','completed combined owner unavailable',{reason:'FACTS_UNAVAILABLE'});if(reading)return operation();reading=true;try{return runtime.read(operation);}finally{reading=false;}};
 try{
  for(const p of options.plannedRoots??[]){
   if(!Number.isSafeInteger(p)||p<0)throw new EngineError('READ_UNAVAILABLE','invalid planned root',{reason:'FACTS_UNAVAILABLE'});
   const at=find(p);if(at<plannedCount&&planned[at]===p)continue;
   if(plannedCount===planned.length){const next=dedicatedArray(Float64Array,Math.max(1,planned.length*2));planningLedger.withScratch('',[next],()=>{next.set(planned);setPlanned(next);},'tables');}
   planned.copyWithin(at+1,at,plannedCount);planned[at]=p;plannedCount++;
  }
  // Shrink before constructing 72-byte rows: overlapping old/new planning arrays
  // and then planning/row storage are both measured, not treated as instant swaps.
  if(planned.length!==plannedCount){const next=dedicatedArray(Float64Array,plannedCount);planningLedger.withScratch('',[next],()=>{next.set(planned.subarray(0,plannedCount));setPlanned(next);},'tables');}
  const planningSamples=planningLedger.classifiedAllocationSamples();
  // MEM-01 3C (C1): the held history's size, from the scan's own entry identity, bounds the backing's offers
  // (PSEUDOCODE-06 C2); each scanned line is offered before its event is applied. MEM-01 3C (C2): with the private feature
  // bit the runtime's event backing reads the events back from this descriptor, checked against that same entry identity,
  // and no spool is written; without it the spool backing is built as before.
  let heldBytes:number|undefined,heldIdentity:Identity|undefined;const heldEvents=options[HELD_EVENT_SOURCE]===true&&planningLedger.stage3A===true;
  const sourceParser = planningLedger.stage3A ? heldLineParser(planningLedger) : parseLine;
  const applyLine = (line: Omit<ScannedLine<unknown>,'bytes'>) => {
   if(state===undefined){state=createOrdinaryReplayState(FORMAT2);if(planningLedger.stage3A)state.hasher=createHeldRecordChain(planningLedger);installEntityRuntime(state,{keepMemoryLedgerOpen:options.memoryLedger!==undefined,memoryLedger:planningLedger,plannedRootsOnly:true,plannedPositions:{values:planned,count:plannedCount},...(heldEvents&&heldIdentity!==undefined?{heldEvents:{fd,identity:heldIdentity}}:heldBytes===undefined?{}:{heldHistoryBytes:heldBytes}),...(options.storeOptions?.tempParent===undefined?{}:{tempParent:options.storeOptions.tempParent}),...(options.storeOptions?.bodyBudgetBytes===undefined?{}:{bodyBudgetBytes:options.storeOptions.bodyBudgetBytes}),...(options.storeOptions?.entityCacheBudgetBytes===undefined?{}:{entityCacheBudgetBytes:options.storeOptions.entityCacheBudgetBytes}),...(options.storeOptions?.eventCacheEntries===undefined?{}:{eventCacheEntries:options.storeOptions.eventCacheEntries}),...(options.storeOptions?.fault===undefined?{}:{workHooks:{fault:options.storeOptions.fault}})});runtime=entityRuntime(state);planningLedger.sample();setPlanned(dedicatedArray(Float64Array,0));planningLedger.sample();}
   runtime?.eventPayloads.offer(line.position,line.offset,line.endOffset);
   const mark = planningLedger.stage3A ? planningLedger.failureMark() : undefined;
   const result = applyEvent(state, line.event);
   if (!result.ok) {
    const fault = mark === undefined ? undefined : planningLedger.failureSince(mark);
    if (fault) throw fault.value;
    throw new EngineError('INVALID_HISTORY', `history rejected at position ${line.position}: ${result.code} (${result.reason})`, {position:line.position, reason:'HISTORY_REJECTED', code:result.code});
   }
   if(runtime===undefined||runtime.eventPayloads.table.get(line.position).recordHash!==line.recordHash)throw new EngineError('HISTORY_CONFLICT','combined event chain did not match held input',{reason:'CHANGED_DURING_RUN',position:line.position});
   observeCommit?.(planningLedger,runtime,line.position);
   if(runtime.rootMemo instanceof PlannedRootTable&&runtime.rootMemo.hasPlan(line.position))withRead(()=>{void state!.stateRoots[line.position];});
   progressEvents=line.position+1;if((progressEvents&63)===0)progress('replay-events');
  };
  const scan=scanHistory(fd,{memoryLedger:planningLedger,borrowLineBytes:true,lineFormatOf,readFirstLine,parseLine:sourceParser,...(options.chunkBytes===undefined?{}:{chunkBytes:options.chunkBytes}),onIdentity(identity){heldBytes=Number(identity.size);heldIdentity=identity;},...(planningLedger.stage3A?{onParsedLine:applyLine}:{onLine:applyLine})});
  if(scan.disposition==='FORMAT2'){
   if(state===undefined||runtime===undefined||runtime.acceptedEvents!==scan.lineCount||runtime.eventPayloads.hasProvisional||runtime.eventPayloads.table.length!==scan.lineCount)throw new EngineError('READ_UNAVAILABLE','completed combined replay unavailable',{reason:'FACTS_UNAVAILABLE'});
   const failure=incompleteMigration(state);if(failure!==undefined)throw new EngineError('INVALID_HISTORY',`history rejected: ${failure.code} (${failure.reason})`,{position:state.events.length,reason:'HISTORY_REJECTED',code:failure.code});
   // Planned roots were computed against their live committed record set.
   progress('replay-final-root',true);
   // f17 (RULINGS-07 F1, MR-123): the final root is a full verified sweep of every live row, also when it was planned.
   withRead(()=>{if(scan.lineCount>0){const store=runtime!.store;try{store.requireFullSweep();const root=state!.stateRoots[scan.lineCount-1];store.confirmFullSweep(root);}catch(error){runtime!.stopped=true;runtime!.ledger.refuse();throw error;}}});
  }
  planningLedger.audit();
  progress('replay-complete',true);
  if(runtime===undefined){setPlanned(dedicatedArray(Float64Array,0));if(options.memoryLedger===undefined)planningLedger.close();else planningLedger.closeAsNestedOwner();}
  const owner=runtime;
  const withMemoryProvider=<T>(provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,operation:()=>T,line:BackingLine='unclassified'):T=>{if(owner===undefined||owner.closed||owner.stopped)throw new EngineError("READ_UNAVAILABLE","combined memory owner unavailable",{reason:owner?.closed?"FACTS_CLOSED":"FACTS_UNAVAILABLE"});try{return owner.ledger.withProvider(provider,operation,line);}catch(error){owner.stopped=true;owner.ledger.refuse();throw error;}};
  const memoryInputs=():Format2MemoryInputs=>{
   if(scan.disposition!=='FORMAT2'||owner===undefined||state===undefined||owner.closed||owner.stopped||owner.eventOpen)throw new EngineError('READ_UNAVAILABLE','format2 memory inputs unavailable',{reason:owner?.closed?'FACTS_CLOSED':'FACTS_UNAVAILABLE',field:'memory'});
   try{
    owner.eventPayloads.assertStable();
    const compact=owner.store.metrics(),frame=owner.frame.counts(),events=owner.eventPayloads.metrics();
    if(owner.acceptedEvents!==scan.lineCount||owner.eventPayloads.hasProvisional||events.committedEvents!==scan.lineCount||compact.eventRecords!==scan.lineCount||state.events.length!==scan.lineCount)throw new EngineError('READ_UNAVAILABLE','format2 memory inputs incomplete',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
    const migrated=state.genesis.migratedFrom,shadow=owner.shadowHashBacking;
    let migratedPrefixEvents:number;
    if(migrated===undefined){
      if(shadow!==undefined||state.shadowHashes!==undefined)throw new EngineError('READ_UNAVAILABLE','unexpected shadow column',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
      migratedPrefixEvents=0; // Proven absence in a completed nonmigrated pass, not an unknown default.
    }else{
      const declared=migrated.position+1,packed=shadow?.metrics();
      if(!Number.isSafeInteger(declared)||declared<1||declared>scan.lineCount||shadow===undefined||packed===undefined||packed.closed||packed.hashes!==declared||state.shadowHashes!==shadow.values||state.shadow?.until!==migrated.position)throw new EngineError('READ_UNAVAILABLE','migrated shadow count mismatch',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
      migratedPrefixEvents=packed.hashes;
    }
    const indexed=owner.rootMemo instanceof PlannedRootTable?{indexEntries:owner.secondaryAllocationInventory().totals.entries}:{};
    const values={...indexed,...owner.ledger.settledWorkFileValues(),plannedPositions:owner.rootMemo instanceof PlannedRootTable?owner.rootMemo.plannedPositions:0,events:scan.lineCount,stateRecords:compact.stateRecords!,admissions:state.intentAdmissions.size,historyBytes:scan.size,migratedPrefixEvents,
      residentPopulationBodyBytes:owner.ledger.residentPopulationBodyBytes(),
      largestBody:Math.max(compact.largestBody!,owner.eventRecords.largestCanonicalBodyBytes),eventCacheLineBytes:events.cachedLineBytesPeak+(events.recordMemoBytesPeak??0),
      hydratedBodyBytes:frame.hydratedBodyBytesPeak,pinnedBodyBytesPeak:frame.pinnedBodyBytesPeak};
    if(!Object.values(values).every(n=>Number.isSafeInteger(n)&&n>=0&&!Object.is(n,-0)))throw new EngineError('READ_UNAVAILABLE','format2 memory inputs invalid',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
    // MEM-01 3C-2: eventCacheLineBytes is the ledger's figure for the held event cache: its line bytes' peak plus, on the
    // eligible route, the event-record memo's charged bytes' peak (RECORD_MEMO_ENTRY_BYTES per binding; 0 elsewhere).
    // Unknown fields remain absent. In particular the unclassified partial
    // owner ledger is never renamed to the five deterministic high-water lines.
    return captureData({schema:'irontrellis-private-format2-memory-inputs/1',complete:false,values,missing:indexed.indexEntries===undefined?MISSING_MEMORY_FIELDS:MISSING_MEMORY_FIELDS.filter(field=>field!=='indexEntries')},4096,64,2) as Format2MemoryInputs;
   }catch(error){owner.stopped=true;try{owner.ledger.refuse();}catch(cleanup){throwWithCleanup(error,[cleanup],'MEMORY_INPUTS_AND_REFUSAL_FAILED');}throw error;}
  };
  const workFileInputs=()=>{
   if(scan.disposition!=='FORMAT2'||owner===undefined||owner.closed||owner.stopped||owner.eventOpen)throw new EngineError('READ_UNAVAILABLE','workfile inputs unavailable',{reason:owner?.closed?'FACTS_CLOSED':'FACTS_UNAVAILABLE',field:'memory'});
   try{owner.eventPayloads.assertStable();return owner.ledger.workFileInputs();}
   catch(error){owner.stopped=true;try{owner.ledger.refuse();}catch(cleanup){throwWithCleanup(error,[cleanup],'WORKFILE_INPUTS_AND_REFUSAL_FAILED');}throw error;}
  };
  return {scan,state,planningSamples,table:owner?.eventPayloads.table??new SegmentedPositionTable(),store:owner?.store,recordView:owner===undefined?undefined:{close:()=>owner.close()},withRead,withMemoryProvider,memoryInputs,workFileInputs,workFiles:function*():IterableIterator<WorkFile>{if(owner!==undefined)yield* owner.workFiles();},qualification:'PRIVATE_COMBINED_CORE_REPLAY_NOT_MEMORY_OR_OPERATOR_ADOPTION' as const};
 }catch(error){progress('replay-failed',true);setPlanned(dedicatedArray(Float64Array,0));try{if(runtime!==undefined)runtime.close();else if(options.memoryLedger===undefined)planningLedger.close();}catch(closeError){if(error instanceof Error&&Object.isExtensible(error))Object.defineProperty(error,'cleanupError',{value:closeError,configurable:true});
  // Review 3A-02 finding 2: on a stage-3A ledger a primary that cannot carry the close error (frozen, or not an object) is
  // thrown inside the branded cleanup aggregate (same message and members), so primaryCleanupFailure and the public
  // refusal still read the original primary. Other ledgers: unchanged (ruling D7).
  else if(planningLedger.stage3A)throwWithCleanup(error,[closeError],'REPLAY_AND_COMBINED_CLOSE_FAILED');
  else throw new AggregateError([error,closeError],'REPLAY_AND_COMBINED_CLOSE_FAILED');}throw error;}
}
