import {representationByteCount} from './representation-byte-count.ts';
import {BackingVersion,backingEpoch,backingEpochGeneration} from './backing-version.ts';
import {LEDGER as LEDGER_SEAMS,ALLOCATION_ORIGINS} from '#test-seams';
import {ownSeam} from './seam-read.ts';
import {tellOperator} from './operator-output.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
import {SlabPool,type SlabSlot,pinPageChunks,unpinPageChunks} from './slab-pool.ts';
import {stagingBuffer,dedicatedBuffer} from './staging-buffer.ts';
import {RecordStoreError,WorkFile,type WorkFileSealSource,type WorkFileSealHandle} from './s1/work-file.ts';
import {writeSync} from 'node:fs';
import {residentOwnerClosed} from './resident-rows.ts';
/** Private partial ledger. Counts are not a memory/1 result, admission, or JS heap census. */
export type BackingLine='tables'|'bodiesInMemory'|'buffers'|'staging'|'commandTables'|'unclassified';
/** the only lines a scratch slot may be shown on (withScratchSlots refuses any other), so the untracked
 * empty reserve of an option-off ledger is at most 2 lines x 8 widths x 16 KiB = 256 KiB (D40-S3a-1). */
export type SlotLine='buffers'|'staging';
export type Bucket='newbornProjection'|'writtenProjection'|'logicalDelta'|'facts'|'forkCanonicalBody'|'pinnedRead';
export const RESIDENT_POPULATION_KINDS=Object.freeze(['authority','budget','ownerKeyEpoch','witnessBinding','witnessPolicy','storageGeneration','storageSlot','recordRetention','genesis','historyVersion'] as const);
const resident=new Set<string>(RESIDENT_POPULATION_KINDS);
function safe(n:number):number{if(!Number.isSafeInteger(n)||n<0)throw Error('OWNER_LEDGER_COUNT');return n;}
const add=(a:number,b:number)=>safe(a+b);
/** 3A-R05 part 2: a typed view over the whole of its store. */
const wholeView=(v:{readonly buffer:ArrayBufferLike}):boolean=>ArrayBuffer.isView(v)&&v.byteOffset===0&&v.byteLength===v.buffer.byteLength;
const LINES:readonly BackingLine[]=['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
type LineTotals = Record<BackingLine, number>;
// These are the same six fixed fields on every sample. Direct field access
// avoids repeated keyed object lookups in the hot scope-entry and exit path.
function addLines(out: LineTotals, physical: LineTotals, text: LineTotals): void {
  out.tables = add(physical.tables, text.tables);
  out.bodiesInMemory = add(physical.bodiesInMemory, text.bodiesInMemory);
  out.buffers = add(physical.buffers, text.buffers);
  out.staging = add(physical.staging, text.staging);
  out.commandTables = add(physical.commandTables, text.commandTables);
  out.unclassified = add(physical.unclassified, text.unclassified);
}
function updateLinePeaks(peaks: LineTotals, current: LineTotals): void {
  peaks.tables = Math.max(peaks.tables, current.tables);
  peaks.bodiesInMemory = Math.max(peaks.bodiesInMemory, current.bodiesInMemory);
  peaks.buffers = Math.max(peaks.buffers, current.buffers);
  peaks.staging = Math.max(peaks.staging, current.staging);
  peaks.commandTables = Math.max(peaks.commandTables, current.commandTables);
  peaks.unclassified = Math.max(peaks.unclassified, current.unclassified);
}
const LINE_BIT:Readonly<Record<string,number>>=Object.freeze({tables:1,bodiesInMemory:2,buffers:4,staging:8,commandTables:16,unclassified:32});
/** a line's index in LINES (own keys only: any other line takes the exact walk). */
const LINE_INDEX:Readonly<Record<string,number>>=Object.freeze({tables:0,bodiesInMemory:1,buffers:2,staging:3,commandTables:4,unclassified:5});
const NO_VIEWS:readonly {readonly buffer:ArrayBufferLike}[]=Object.freeze([]);const NO_STORES:readonly ArrayBufferLike[]=Object.freeze([]);
/** One active scratch scope: its text, the views it was given (copied at entry, so the scope shows a fixed list), its line,
 * and, for the scope totals, the stores of those views and the line's index; stores is undefined when the scope takes the
 * exact walk (a line outside LINES, or a view whose store is not fixed: not a typed view, or one with its own buffer key).
 * On an option-off ledger the row is the pre-totals one (the caller's list, no stores, no line index). */
type ScopeRow={textUnits:number;buffers:readonly {readonly buffer:ArrayBufferLike}[];line:BackingLine;stores?:readonly ArrayBufferLike[]|undefined;li?:number};
/** A store shown by the active scopes: its bytes when counted, its reference count per line, its class (a LINES index:
 * the one known line it is shown on, else unclassified), whether the owned set the totals were built on holds it, and its
 * place in the list. */
type ScopeStore={readonly store:ArrayBufferLike;bytes:number;readonly counts:number[];refs:number;cls:number;owned:boolean;at:number};
const classOfCounts=(counts:readonly number[]):number=>{let known=5,n=0;for(let i=0;i<5;i++)if(counts[i]!==0){known=i;n++;}return n===1?known:5;};
/** A provider record: its buffers (with the Stage 2B stamp of the enumeration that last saw each), in the order the
 * enumeration that built the record first yielded them (today's Set order), its line and its version. */
type ProviderRecord={buffers:Map<ArrayBufferLike,number>;order:ArrayBufferLike[];line:BackingLine;version:number|undefined};
type Row={bucket:Bucket;bytes:number};
/** 3A-R08: where a capture was entered (the M5 counter's site). */
type CaptureSite='sample'|'stableEntry'|'stableExit'|'audit'|'report';
/** Private ledger options (3A-R04). stage3A: the stage-3A close outcome and, later, the stage-3A refusals and capture exit. */
export type OwnerMemoryLedgerOptions=Readonly<{stage3A?:boolean;boundedStaging?:boolean}>;
/** 3A-R12: OPEN until close; CLOSING during the first close; then ELIGIBLE (latched, never failed), INELIGIBLE (not
 * latched; closed plainly) or FAILED (a close error, or a latched ledger whose owner failed). UNRECORDED: not stage-3A. */
export type LedgerDisposition='UNRECORDED'|'OPEN'|'CLOSING'|'ELIGIBLE'|'INELIGIBLE'|'FAILED';
type CloseRecord=Readonly<{thrown:boolean;value:unknown;errors:readonly unknown[]}>;
/** One registered work file in the seal registry (stage-3A ledgers): active until its close, then folded into the
 * registry's counts. written: a write was attempted (the file was opened); generation: positive writes so far; checked:
 * the phase whose sweep last passed over this file, its token and the generation it saw. */
type SealEntry={readonly source:WorkFileSealSource;readonly kind:'core'|'gateway-metadata';readonly order:number;active:boolean;written:boolean;poisoned:boolean;generation:number;checkedKind:SealPhase|undefined;checkedToken:number;checkedGeneration:number};
/** OPEN after the replay and CLOSE before the owner's resources close sweep every active file; RETIRE sweeps the old
 * files of a replacement or disposal before they are released; QUERY does the same for gateway query metadata. */
export type SealPhase='OPEN'|'CLOSE'|'RETIRE'|'QUERY';
/** The sweep's scratch, at most this many bytes. */
const SEAL_CHUNK=64*1024;
const CLOSE_IN_PROGRESS:CloseRecord=Object.freeze({thrown:false,value:undefined,errors:Object.freeze([])});
const CLOSED_OK:CloseRecord=Object.freeze({thrown:false,value:undefined,errors:Object.freeze([])});
export class OwnerMemoryLedger {
 readonly #workFiles=new Map<object,()=>Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>>();
 #gatewayMetadataFiles=0;
 #workFileCompactions=0;
 recordWorkFileCompaction(){this.#workFileCompactions=add(this.#workFileCompactions,1);this.#workFileVersion=add(this.#workFileVersion,1);}
 /** Registered-file fields only; caller must capture at its settled boundary before cleanup. */
 settledWorkFileValues(){this.settle();this.audit();const input=this.#workFileInputs();if(input.dependencyInputs.dependencyUnaccountedFiles!==0)throw Error('OWNER_WORKFILE_DEPENDENCIES_INCOMPLETE');return Object.freeze({...input.values,workFileLiveBytes:input.dependencyInputs.knownDependencyLiveBytes,workFileCompactions:this.#workFileCompactions});}

 #workFileRetiredBytes=0;#workFilesRegistered=0;#workFilesRetired=0;#workFileVersion=0;#workFileUncertain=false;#workFileSampling=false;
 /** Every work file registers here at construction, opened or not. On a stage-3A ledger a file that describes itself
  * (seal) also gets a seal entry beside its accounting registration, and its handle (seal) for sealed writes. */
 registerWorkFile(read:()=>Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>,kind:'core'|'gateway-metadata'='core',source?:WorkFileSealSource){
   if(kind==='gateway-metadata')this.#gatewayMetadataFiles=add(this.#gatewayMetadataFiles,1);
   const token=Object.create(null) as object;this.#workFiles.set(token,read);this.#workFilesRegistered=add(this.#workFilesRegistered,1);this.#workFileVersion=add(this.#workFileVersion,1);let released=false;
   const entry=this.#sealEntries===undefined||source===undefined?undefined:this.#sealRegister(token,source,kind);
   const accounting={changed:()=>{if(released)throw this.#failure(Error('OWNER_WORKFILE_RELEASED'));this.#workFileVersion=add(this.#workFileVersion,1);},closed:(length:number)=>{if(released)return;try{safe(length);}catch(error){throw this.#failure(error);}this.#workFileRetiredBytes=add(this.#workFileRetiredBytes,length);this.#workFiles.delete(token);this.#workFilesRetired=add(this.#workFilesRetired,1);this.#workFileVersion=add(this.#workFileVersion,1);released=true;if(entry!==undefined)this.#sealClosed(token,entry);},uncertain:()=>{this.#workFileUncertain=true;this.#workFileVersion=add(this.#workFileVersion,1);if(entry!==undefined)this.#sealPoison(entry);}};
   if(entry===undefined)return Object.freeze(accounting);
   const seal=this.#sealHandle(entry);this.#sealOfHandle.set(seal,entry);return Object.freeze({...accounting,seal});
 }
 /** The seal registry (stage-3A ledgers only; undefined otherwise): active entries in registration order, and the counts
  * of the entries already closed. A closed file is closed-empty (never written) or closed-unverified. */
 readonly #sealEntries:Map<object,SealEntry>|undefined;
 #sealRegistered=0;#sealClosedEmpty=0;#sealClosedUnverified=0;#sealPoisoned=0;
 #sealRegister(token:object,source:WorkFileSealSource,kind:'core'|'gateway-metadata'):SealEntry{
   const entry:SealEntry={source,kind,order:this.#sealRegistered,active:true,written:false,poisoned:false,generation:this.#sealCounterStart,checkedKind:undefined,checkedToken:0,checkedGeneration:-1};
   this.#sealEntries!.set(token,entry);this.#sealRegistered=add(this.#sealRegistered,1);return entry;
 }
 #sealHandle(entry:SealEntry):WorkFileSealHandle{
   return Object.freeze({
     // before every write syscall: a poisoned entry takes no more bytes; the counter is checked before it can overflow.
     write:()=>{if(entry.poisoned)throw new RecordStoreError('WORK_FILE_MISMATCH');if(entry.generation>=Number.MAX_SAFE_INTEGER){this.#sealPoison(entry);throw new RecordStoreError('WORK_FILE_MISMATCH');}entry.written=true;},
     wrote:(bytes:number,hashed:boolean)=>{entry.generation+=1;if(hashed)this.#sealHashedBytes=add(this.#sealHashedBytes,bytes);},
     poison:()=>this.#sealPoison(entry),
     retire:(group:readonly WorkFileSealHandle[])=>this.#sealRetire(group),
   });
 }
 readonly #sealOfHandle=new WeakMap<object,SealEntry>();
 #sealToken=0;#sealCounterStart=0;#sealRunning:SealPhase|undefined;#closePassed=0;#sealDeclined=false;#sealed=false;
 readonly #sealPhases:Record<SealPhase,number>={OPEN:0,CLOSE:0,RETIRE:0,QUERY:0};#sealSwept=0;#sealClosedSealed=0;#sealScopes=0;
 /** Failures that came out of this ledger's own samples and work-file accounting, in order (the first 64 kept) and counted.
  * A caller that hides failures behind a public refusal takes a mark before its work and, when the work fails, rethrows
  * the first ledger failure since the mark, so a failed sample or count stays the primary error. */
 // The first 64 failures, and always the latest: a mark taken after the first 64 still finds a failure recorded since it.
 #failures:{value:unknown}[]=[];#latestFailure:{value:unknown}|undefined;#failureCount=0;
 #failure(error:unknown):unknown{const entry={value:error};if(this.#failures.length<64)this.#failures.push(entry);this.#latestFailure=entry;this.#failureCount++;return error;}
 failureMark():number{return this.#failureCount;}
 failureSince(mark:number):{value:unknown}|undefined{return mark<this.#failureCount?this.#failures[mark]??this.#latestFailure:undefined;}
 /** The seal's own I/O: bytes the sweeps read (through the 'seal' hook operation, so never counted as reads) and bytes
  * hashed as they were written. Shown by sealCensus() and by the opt-in seal readout line (#sealReadout). */
 #sealReadBytes=0;#sealHashedBytes=0;
 /** A file closes sealed only under a passed phase that still covers it: its own RETIRE or QUERY, or the current CLOSE,
  * at the generation that phase saw. OPEN is never close permission. */
 #sealCovered(entry:SealEntry):boolean{
   if(entry.poisoned||entry.checkedGeneration!==entry.generation)return false;
   return entry.checkedKind==='RETIRE'||entry.checkedKind==='QUERY'||(entry.checkedKind==='CLOSE'&&entry.checkedToken===this.#closePassed);
 }
 /** Whether the registry may start a phase now: a stage-3A ledger, not declined (the ordinary route), not failed, not
  * closing or closed, no phase running, and the CLOSE window not yet open (no phase starts inside CLOSE). */
 #sealMayRun():boolean{return this.#sealEntries!==undefined&&!this.#sealDeclined&&!this.#poisoned&&this.#closeRecord===undefined&&this.#phase!=='closed'&&this.#sealRunning===undefined&&this.#closePassed===0;}
 /** One phase over the given entries, in registration order, with a fresh token. Every file's identity (descriptor,
  * length, ctime) is taken before its first chunk and checked after its last, and again for every file after the last
  * file's last chunk. The entries are marked only after every file passed; any failure poisons the ledger first. */
 #sealPhase(kind:SealPhase,entries:readonly SealEntry[]):void{
   if(this.#sealRunning!==undefined)throw new RecordStoreError('WORK_FILE_MISMATCH');
   if(this.#sealToken>=Number.MAX_SAFE_INTEGER){this.#poisoned=true;throw new RecordStoreError('WORK_FILE_MISMATCH');}
   const token=++this.#sealToken;this.#sealRunning=kind;
   try{
     let largest=0;for(const entry of entries){if(entry.poisoned)throw new RecordStoreError('WORK_FILE_MISMATCH');largest=Math.max(largest,entry.source.length);}
     const before=entries.map(entry=>entry.source.identity());
     const counted=(bytes:number)=>{this.#sealReadBytes=add(this.#sealReadBytes,bytes);};
     if(largest!==0){
       const scratch=dedicatedBuffer(Math.min(SEAL_CHUNK,Math.max(largest,4096)));this.#sealScopes+=1;
       this.withScratch('',[scratch],()=>{
         for(let i=0;i<entries.length;i++){if(before[i]===undefined)continue;entries[i]!.source.sweep(scratch,counted);entries[i]!.source.confirm(before[i]);}
       },'buffers');
     }
     for(let i=0;i<entries.length;i++)entries[i]!.source.confirm(before[i]);
     for(const entry of entries){entry.checkedKind=kind;entry.checkedToken=token;entry.checkedGeneration=entry.generation;}
     this.#sealPhases[kind]+=1;this.#sealSwept=add(this.#sealSwept,entries.length);
     if(kind==='CLOSE')this.#closePassed=token;
   }catch(error){this.#poisoned=true;throw error;}
   finally{this.#sealRunning=undefined;}
 }
 /** The owner's seal points: OPEN after its replay, CLOSE before its resources close. Only an eligible ledger seals; on
  * any other (not latched, the ordinary route, failed, closed) this does nothing, and claims is never called. Each runs
  * once. claims lists the work files the owner's components hold, gathered from them and not from this registry; it is
  * compared with the active set before the sweep (#sealReconcile). */
 sealPoint(kind:'OPEN'|'CLOSE',claims:()=>Iterable<WorkFile>):void{
   if(!this.#eligible||!this.#sealMayRun()||(kind==='OPEN'&&this.#sealPhases.OPEN!==0))return;
   // first the deferred writes: before CLOSE every participant's open iterators are finalized (a compaction they finish may
   // still retire and create files), then every participant settles; a failure poisons the ledger and returns before any
   // token is taken. Only then are the claims and the active set read, fresh, and the phase runs.
   try{if(kind==='CLOSE')for(const participant of [...this.#settlers])participant.finalizeIterators();this.settle();}catch(error){this.#poisoned=true;throw error;}
   this.#sealReconcile(claims);
   this.#sealPhase(kind,[...this.#sealEntries!.values()]);
 }
 /** Owners that hold deferred writes (stage-3A ledgers only): settle() writes them, finalizeIterators() closes their open
  * iterators before CLOSE. */
 readonly #settlers=new Set<Readonly<{settle():void;finalizeIterators():void}>>();
 #settling=false;#settleRuns=0;#settleRefusals=0;
 /** Registers a participant on a stage-3A ledger and returns its removal; any other ledger registers nothing (D7). */
 registerSettle(participant:Readonly<{settle():void;finalizeIterators():void}>):()=>void{
   if(!this.#stage3A)return ()=>{};
   this.#settlers.add(participant);return ()=>{this.#settlers.delete(participant);};
 }
 /** Writes every participant's deferred writes, once, before a seal point and at the entry of every report that reads
  * work-file or allocation state. It runs only outside sampling: inside a sample, a provider enumeration, a stable frame or
  * another settle it refuses SOURCE_INDEX_MUTATION_DURING_READ and writes nothing (a participant's own kept failure is
  * rethrown by its settle, never replaced). A failure poisons the ledger. Without participants it does nothing. */
 settle():void{
   if(this.#settlers.size===0)return;
   if(this.#settling||this.#sampleDepth!==0||this.#captureDepth!==0||this.#stableOwned!==undefined){this.#settleRefusals=add(this.#settleRefusals,1);throw new Error('SOURCE_INDEX_MUTATION_DURING_READ');}
   this.#settling=true;
   try{for(const participant of [...this.#settlers])participant.settle();this.#settleRuns=add(this.#settleRuns,1);}
   catch(error){this.#poisoned=true;throw error;}
   finally{this.#settling=false;}
 }
 /** For tests and receipts: participants, completed settles and refused ones. */
 settleCensus(){return Object.freeze({participants:this.#settlers.size,runs:this.#settleRuns,refusals:this.#settleRefusals});}
 #claimChecks=0;#claimedFiles=0;
 /** The independent cross-check of a seal point: every claimed file must be registered here and still active, and
  * claimed once (otherwise it is missing); every active Core file must be claimed (otherwise it is unknown). Gateway
  * query metadata belongs to no Core owner and is exempt when unclaimed. Any difference refuses WORK_FILE_MISMATCH and
  * poisons the ledger before any sweep runs, so no sweep result counts. A failure while the claims are gathered poisons
  * the ledger too. */
 #sealReconcile(claims:()=>Iterable<WorkFile>):void{
   try{
     const claimed=new Set<SealEntry>();
     for(const file of typeof claims==='function'?claims():[]){
       const handle=WorkFile.sealHandleOf(file),entry=handle===undefined?undefined:this.#sealOfHandle.get(handle);
       if(entry===undefined||!entry.active||claimed.has(entry))throw new RecordStoreError('WORK_FILE_MISMATCH');
       claimed.add(entry);
     }
     for(const entry of this.#sealEntries!.values())if(entry.kind==='core'&&!claimed.has(entry))throw new RecordStoreError('WORK_FILE_MISMATCH');
     this.#claimChecks+=1;this.#claimedFiles=claimed.size;
   }catch(error){this.#poisoned=true;throw error;}
 }
 /** RETIRE (QUERY for gateway query metadata) over the files of one replacement or disposal, unless a passed phase still
  * covers them. Nothing runs where no phase may start; those files then close unverified. */
 #sealRetire(group:readonly WorkFileSealHandle[]):void{
   const entries:SealEntry[]=[];for(const handle of group){const entry=this.#sealOfHandle.get(handle);if(entry!==undefined&&entry.active&&!this.#sealCovered(entry)&&!entries.includes(entry))entries.push(entry);}
   if(entries.length===0||!this.#sealMayRun())return;
   entries.sort((a,b)=>a.order-b.order);
   this.#sealPhase(entries.every(entry=>entry.kind==='gateway-metadata')?'QUERY':'RETIRE',entries);
 }
 /** The ordinary route: this ledger will never seal, so its files close plainly (no sweep, no seal error). */
 declineSeal():void{this.#sealDeclined=true;}
 /** The seal outcome the publication gate reads: SEALED only for a latched ledger that closed ELIGIBLE after a passed
  * CLOSE, with every registered file closed sealed or empty, none unverified or poisoned, and as many accounting
  * retirements as registrations. Decided at the end of the first close; never visible before. */
 sealOutcome():Readonly<{eligible:boolean;seal:'SEALED'|'NOT_SEALED'}>{return Object.freeze({eligible:this.#eligible,seal:this.#sealed&&this.#disposition==='ELIGIBLE'?'SEALED' as const:'NOT_SEALED' as const});}
 /** A failed write, close or check: the entry, its owner and the registry can no longer seal. Never throws. */
 #sealPoison(entry:SealEntry){if(!entry.poisoned){entry.poisoned=true;this.#sealPoisoned+=1;}this.#poisoned=true;}
 #sealClosed(token:object,entry:SealEntry){
   this.#sealEntries!.delete(token);entry.active=false;
   if(!entry.written&&!entry.poisoned&&entry.source.length===0)this.#sealClosedEmpty+=1;else if(this.#sealCovered(entry))this.#sealClosedSealed+=1;else this.#sealClosedUnverified+=1;
 }
 /** For tests and receipts: the seal registry's counts (tracked: false on a ledger without one). */
 sealCensus(){
   const entries=this.#sealEntries;if(entries===undefined)return Object.freeze({tracked:false as const});
   let written=0,poisoned=0;for(const e of entries.values()){if(e.written)written++;if(e.poisoned)poisoned++;}
   return Object.freeze({tracked:true as const,registered:this.#sealRegistered,active:entries.size,activeWritten:written,activePoisoned:poisoned,poisoned:this.#sealPoisoned,closedEmpty:this.#sealClosedEmpty,closedSealed:this.#sealClosedSealed,closedUnverified:this.#sealClosedUnverified,phases:Object.freeze({...this.#sealPhases}),sweptFiles:this.#sealSwept,sweepScopes:this.#sealScopes,closePassed:this.#closePassed!==0,declined:this.#sealDeclined,claimChecks:this.#claimChecks,claimedFiles:this.#claimedFiles,sweepReadBytes:this.#sealReadBytes,writeHashedBytes:this.#sealHashedBytes});
 }
 /** The seal readout: with IRONTRELLIS_REPLAY_PROGRESS=1, a stage-3A ledger writes one scalar-only line to stderr at its
  * first close, beside the replay progress lines: the seal outcome, the sweeps by phase, the files swept, the bytes the
  * sweeps read and the bytes hashed as written. The command's result is unchanged, and so is everything an option-off
  * ledger does. A failed delivery changes nothing. */
 #sealReadout():void{
   if(this.#sealEntries===undefined||process.env['IRONTRELLIS_REPLAY_PROGRESS']!=='1')return;
   const p=this.#sealPhases;
   try{tellOperator(JSON.stringify({schema:'irontrellis-replay-progress/1',phase:'seal',seal:this.sealOutcome().seal,sweeps:p.OPEN+p.CLOSE+p.RETIRE+p.QUERY,open:p.OPEN,close:p.CLOSE,retire:p.RETIRE,query:p.QUERY,sweptFiles:this.#sealSwept,sweepReadBytes:this.#sealReadBytes,writeHashedBytes:this.#sealHashedBytes})+'\n',line=>writeSync(2,line));}catch{}
 }
 /** The resident readout: at a stage-3A ledger's first close its owner's arena stops counting as live; with
  * IRONTRELLIS_REPLAY_PROGRESS=1 one scalar-only line follows the seal line (an owner that made no arena writes none): the owners whose arenas were live at the peak,
  * the peak arena pages in use summed over them, the spill runs, spilled-page reads and spill compactions since the
  * previous such line, and this owner's arena size. The command's result is unchanged; option-off ledgers never get here. */
 #residentReadout():void{
   const r=residentOwnerClosed(this);
   if(r===undefined||process.env['IRONTRELLIS_REPLAY_PROGRESS']!=='1')return;
   try{tellOperator(JSON.stringify({schema:'irontrellis-replay-progress/1',phase:'resident',owners:r.owners,peakPages:r.peakPages,spills:r.spills,spilledReads:r.spilledReads,spillCompactions:r.spillCompactions,arenaBytes:r.arenaBytes})+'\n',line=>writeSync(2,line));}catch{}
 }
 /** Physical registered Core and Gateway metadata files. Semantic live/compaction
  * bookkeeping are not supplied, so this is never a complete memory/1 ledger. */
 /** AMEND-S1 item 2 (DESIGN-02 s2.6, route R6): an audit runs first. */
 workFileInputs(){this.settle();this.audit();return this.#workFileInputs();}
 #workFileInputs(){
   if(this.#workFileUncertain||this.#workFileSampling)throw Error('OWNER_WORKFILE_ACCOUNTING_UNAVAILABLE');
   this.#workFileSampling=true;const version=this.#workFileVersion;let length=0,opened=0,knownDependencyLiveBytes=0,dependencyAccountedFiles=0,dependencyUnaccountedFiles=0;
   try{for(const read of this.#workFiles.values()){const value=read();safe(value.length);if(typeof value.opened!=='boolean')throw Error('OWNER_WORKFILE_COUNT');if(value.dependencyLiveBytes===undefined)dependencyUnaccountedFiles=add(dependencyUnaccountedFiles,1);else{safe(value.dependencyLiveBytes);if(value.dependencyLiveBytes>value.length)throw Error('OWNER_WORKFILE_LIVE_EXCEEDS_LENGTH');knownDependencyLiveBytes=add(knownDependencyLiveBytes,value.dependencyLiveBytes);dependencyAccountedFiles=add(dependencyAccountedFiles,1);}length=add(length,value.length);if(value.opened)opened=add(opened,1);}
     if(version!==this.#workFileVersion||this.#workFileUncertain)throw Error('OWNER_WORKFILE_ACCOUNTING_CHANGED');
     return Object.freeze({schema:'irontrellis-private-core-workfiles/1' as const,complete:false as const,scope:this.#gatewayMetadataFiles===0?'CORE_OWNER_FILES_ONLY' as const:'CORE_AND_GATEWAY_METADATA_FILES' as const,values:Object.freeze({workFileAppendedBytes:add(this.#workFileRetiredBytes,length),workFileLength:length}),registeredFiles:this.#workFilesRegistered,retiredFiles:this.#workFilesRetired,activeFileInstances:this.#workFiles.size,openedFiles:opened,dependencyInputs:Object.freeze({knownDependencyLiveBytes,dependencyAccountedFiles,dependencyUnaccountedFiles}),missing:Object.freeze(['workFileLiveBytes','workFileCompactions'] as const),gatewayCompanionFilesIncluded:this.#gatewayMetadataFiles>0,gatewayMetadataFilesRegistered:this.#gatewayMetadataFiles});
   }catch(error){this.#workFileUncertain=true;throw error;}finally{this.#workFileSampling=false;}
 }
 readonly #rows=new Map<string,Row>();readonly #totals:Record<Bucket,number>={newbornProjection:0,writtenProjection:0,logicalDelta:0,facts:0,forkCanonicalBody:0,pinnedRead:0};
 readonly #peaks={...this.#totals};readonly #providers=new Map<PropertyKey,()=>Iterable<{readonly buffer:ArrayBufferLike}>>();readonly #providerLines=new Map<PropertyKey,BackingLine>();
 #stableOwned:Set<ArrayBufferLike>|undefined;#stableOwnedBytes=0;
 #ownedClassTotals:Record<BackingLine,number>={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0};
 #classPeaks={...this.#ownedClassTotals};#classCurrent={...this.#ownedClassTotals};#textCurrent={...this.#ownedClassTotals};#boundedCurrent={...this.#ownedClassTotals};#boundedPeaks={...this.#ownedClassTotals};#ambiguousOwned=0;#classifiedSamples=0;
    #providerVersions = new Map<PropertyKey,()=>number>();
    #providerSnapshots = new Map<PropertyKey,ProviderRecord>();
    // MEM-01 Stage 2 (DESIGN-02 section 3.3, DESIGN-03 section 2, PSEUDOCODE-03 P1''). Every call that happens today still
    // happens in the same order; only the cost of one sample() changes. Each step has its own switch (test seam).
    readonly #steps={a:true,b:true,c:true,d:true};
    readonly #denseAudit:boolean;
    #sampleDepth=0;#captureDepth=0;#captureRan=false;
    #stampNow=0;
    #regEpoch=0;#capturedEpoch=-1;#capturedGeneration=-1;#capturedReg=-1;
    readonly #counted=new Set<PropertyKey>();
    readonly #distinct:ArrayBufferLike[]=[];readonly #lineBuffers:ArrayBufferLike[]=[];readonly #lineMasks:number[]=[];
    #spareClass:Record<BackingLine,number>={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0};
    #spareText:Record<BackingLine,number>={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0};
    /** 3A-R04/R11/R12: private stage-3A behavior, off by default; only the three commands' owners turn it on. */
    readonly #stage3A:boolean;
    /** Charge the shared scratch pool once and stream staging into the available record budget. */
    readonly #boundedStaging:boolean;
    get boundedStaging():boolean {return this.#boundedStaging;}
    #disposition:LedgerDisposition;#eligible=false;#poisoned=false;
    #closeRecord:CloseRecord|undefined;
    /** 3A-R05 part 2 (PSEUDOCODE-06 A1 validate; S3-03): on a stage-3A ledger in the test build, the allocation-origin
     * reader. Every shown view must be a whole dedicated store with a recorded origin, a bare record of one, or a subview
     * of a store whose whole owner is live now: granted by the last enumeration of a registered provider or shown whole by
     * an active scratch scope. Anything else is OWNER_LEDGER_SHARED_BACKING. Grants are live and scoped: a provider's are
     * replaced at each enumeration and dropped with the provider; a scope's last only while it is active. */
    readonly #originOf:((store:ArrayBufferLike)=>boolean)|undefined;
    readonly #providerGrants=new Map<PropertyKey,ArrayBufferLike[]>();
    /** 3A item 4 (review 3A-01; PSEUDOCODE-06 A1 "Issue and revoke whole-owner grants at provider installation, buffer-set
     * mutation and removal"): the stores whose live whole owner each provider's last validated enumeration relied on (its
     * subviews and bare records of stores it does not grant itself). A provider skipped by a later capture is checked
     * again against the owners live then, so a grant revoked elsewhere (another provider's enumeration, an unregistration,
     * the end of a scratch scope) refuses an unchanged dependent. */
    readonly #providerDeps=new Map<PropertyKey,ArrayBufferLike[]>();
    /** Review 3A-02 finding 5 (test build): providers a failed pass enumerated. Their last validated record (version, stores,
     * order) is kept as the baseline; until a pass completes, each is enumerated again and compared with that baseline even
     * at an unchanged version, so a failure elsewhere can never certify a backing that changed under the same version. */
    readonly #revalidate=new Set<PropertyKey>();
    /** 3A-R08 (ruling D7, note question 4): the whole-capture exit, on stage-3A ledgers only (step d, on by default). */
    readonly #exitOn:boolean;
    /** 3A-R08: the M5 capture counter (test seam only; undefined in production). */
    readonly #onCapture:((site:CaptureSite,fast:boolean)=>void)|undefined;
    readonly #auditStagingPolls=ownSeam(LEDGER_SEAMS,'auditStagingPolls')===true;
    readonly #observeBuffers: ReturnType<NonNullable<typeof LEDGER_SEAMS.buffers>>;
    constructor(options:OwnerMemoryLedgerOptions={}){
      this.#boundedStaging=options.stage3A===true || options.boundedStaging===true;
      this.#stage3A=options.stage3A===true;this.#disposition=this.#stage3A?'OPEN':'UNRECORDED';this.#sealEntries=this.#stage3A?new Map():undefined;
      const originOf=ownSeam(ALLOCATION_ORIGINS,'has');this.#originOf=this.#stage3A&&typeof originOf==='function'?originOf:undefined;this.#slotViews=this.#originOf===undefined?undefined:new WeakMap();this.#slotsByStore=this.#originOf===undefined?undefined:new WeakMap();
      this.#observeBuffers=ownSeam(LEDGER_SEAMS,'buffers')?.(this, sink=>{
        for(const [name,read] of this.#providers)sink.provider(name,this.#providerLines.get(name)!,read());
        for(const row of this.#scratch)sink.scope(row.line,row.buffers,row.textUnits);
        for(const {line,read} of this.#externalText.values())sink.text(line,read());
      });
      const steps=ownSeam(LEDGER_SEAMS,'steps');
      if(steps!==undefined){for(const k of ['a','b','c','d'] as const){const v=ownSeam(steps,k);if(v===false)this.#steps[k]=false;}}
      this.#denseAudit=ownSeam(LEDGER_SEAMS,'denseAudit')===true;
      this.#exitOn=this.#stage3A&&this.#steps.d;const onCapture=ownSeam(LEDGER_SEAMS,'onCapture');this.#onCapture=typeof onCapture==='function'?onCapture:undefined;
      const start=ownSeam(LEDGER_SEAMS,'stampStart');if(typeof start==='number'&&Number.isSafeInteger(start)&&start>=0)this.#stampNow=start;
      // test seam (inert when published): a stage-3A ledger's seal phase token and each new seal entry's write counter start
      // here, so a test reaches their overflow guards.
      const sealStart=ownSeam(LEDGER_SEAMS,'sealCounterStart');if(this.#stage3A&&typeof sealStart==='number'&&Number.isSafeInteger(sealStart)&&sealStart>=0){this.#sealToken=sealStart;this.#sealCounterStart=sealStart;}
    }
    /** Stage 2B: one stamp per enumeration; 0 is never live. At 2^53 - 1 every stamp is set to 0 and the stamp restarts. */
    #nextStamp():number{
      if(this.#stampNow>=Number.MAX_SAFE_INTEGER){for(const r of this.#providerSnapshots.values())for(const b of r.buffers.keys())r.buffers.set(b,0);this.#stampNow=0;}
      return ++this.#stampNow;
    }
    #registrationsChanged(){this.#regEpoch=this.#regEpoch>=Number.MAX_SAFE_INTEGER?0:this.#regEpoch+1;this.#capturedReg=-1;}
    /** Stage 2C: a versioned provider whose reader is built only from counters that move the process-wide change epoch
     * (backing-version.ts), and from backing objects whose swaps move it (contract C7). Its reader may be skipped while
     * nothing moved. The reader and the enumerator must not call the ledger or change any provider (contract C11). */
    /** dynamic (3A-R06, the gateway's connection): an issued counter on a provider whose buffers may change inside a read
     * frame; it stays excluded from stable frames like registerDynamic. */
    registerCounted(name:PropertyKey, provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>, version:()=>number, line:BackingLine, dynamic=false) {
        this.registerVersioned(name, provider, version, line);
        this.#counted.add(name);
        if(dynamic)this.#dynamicProviders=true;
    }
    /** A reusable native operand. Only replacement of its backing moves the counter. */
    get inStableFrame(){return this.#stableOwned!==undefined;}
    operandSlot(name: string, initial: number) {
      const id = Symbol(name), version = new BackingVersion(), stores = [dedicatedBuffer(initial)];
      this.registerCounted(id, () => stores, () => version.value, 'buffers');
      return {
        get capacity() { return stores[0]?.length ?? 0; },
        reserve(bytes: number) {
          const current = stores[0];
          if (!current) throw Error('OWNER_LEDGER_SLOT_CLOSED');
          if (bytes <= current.length) return current;
          const next = dedicatedBuffer(bytes);
          stores[0] = next;
          version.bump();
          return next;
        },
        close: () => {
          if (stores.length === 0) return;
          this.#unregister(id);
          stores.length = 0;
        },
      };
    }
    #ownedRefs = new Map<ArrayBufferLike,{counts:number[];bytes:number}>();
    #ownedSet = new Set<ArrayBufferLike>();
    /** moves whenever a store enters or leaves the owned set: the scope totals' owned/scratch split is valid only at the
     * membership it was built on. */
    #ownedMembership=0;#stableMembership=0;
    #lineNames:readonly BackingLine[] = ['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
    registerVersioned(name:PropertyKey, provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>, version:()=>number, line:BackingLine) {
        this.register(name, provider, line);
        this.#providerVersions.set(name, version);
        this.#registrationsChanged();
    }
    #classOf(counts:readonly number[]) {
        let selected:BackingLine='unclassified', known=0;
        for(let i=0;i<5;i++) if(counts[i]) {selected=this.#lineNames[i]!;known++;}
        return {line:(known===1?selected:'unclassified') as BackingLine, ambiguous:known>1};
    }
    #adjust(buffer:ArrayBufferLike, line:BackingLine, delta:number) {
        let entry=this.#ownedRefs.get(buffer);
        if(entry) {
            const old=this.#classOf(entry.counts);
            this.#ownedClassTotals[old.line]-=entry.bytes;
            if(old.ambiguous)this.#ambiguousOwned--;
        } else {
            if(delta<0)throw Error('OWNER_LEDGER_REFERENCE');
            entry={counts:[0,0,0,0,0,0],bytes:0};
            this.#ownedRefs.set(buffer,entry);this.#ownedSet.add(buffer);this.#ownedMembership++;
        }
        const index=this.#lineNames.indexOf(line);
        entry.counts[index]=(entry.counts[index]??0)+delta;
        if(entry.counts[index]!<0)throw Error('OWNER_LEDGER_REFERENCE');
        if(entry.counts.every(n=>n===0)) {
            this.#ownedRefs.delete(buffer);this.#ownedSet.delete(buffer);this.#ownedMembership++;return;
        }
        entry.bytes=buffer.byteLength;
        const current=this.#classOf(entry.counts);
        this.#ownedClassTotals[current.line]=add(this.#ownedClassTotals[current.line],entry.bytes);
        if(current.ambiguous)this.#ambiguousOwned++;
    }
    /** Today's #captureOwned (012699c :75-98) statement for statement, with step 2B (an unchanged set is detected without
     * building a Set) and step 2C (a counted reader is skipped at its turn while nothing moved). After a nested capture,
     * or when only the order changed, today's reconciliation runs against the record fetched before the enumeration. */
    /** audit (AMEND-S1 item 2, DESIGN-02 s2.6): trust no reader. No skip; every provider is enumerated; one whose reader
     * says "unchanged" must match its record exactly, and a versioned provider may not yield a resizable buffer; the rest
     * are reconciled as by any capture. Moves no sample and no peak. */
    /** 3A-R08 (DESIGN-06 3A para 2; PSEUDOCODE-06 A2 capture): the whole-capture exit. On a stage-3A ledger a capture skips
     * every reader only when every registered provider is counted, the snapshot has one record per registration (it
     * corresponds to them: the last completed capture ran at this registration epoch), and that capture's stamp still
     * matches the registration epoch, the global epoch and its generation; never inside another capture (a nested capture
     * takes the full route) and never for an audit. A plain versioned or reader-less provider (a plain temporary
     * included) disables it. Dense mode takes the full capture instead, which checks every reader, the enumerated
     * identities, counts, byte lengths and lines against the skipped snapshot, and then compares the totals
     * (OWNER_LEDGER_AUDIT_MISMATCH). Otherwise the full capture runs as before. */
    #captureOwned(audit=false,site:CaptureSite='sample') {
        if(!audit&&this.#exitOn&&this.#steps.c&&this.#captureDepth===0&&this.#counted.size===this.#providers.size&&this.#providerSnapshots.size===this.#providers.size&&backingEpoch()===this.#capturedEpoch&&backingEpochGeneration()===this.#capturedGeneration&&this.#regEpoch===this.#capturedReg){
            this.#onCapture?.(site,true);
            if(!this.#denseAudit){this.#captureRan=true;return this.#ownedSet;}
            const t=this.#ownedClassTotals,size=this.#ownedSet.size,ambiguous=this.#ambiguousOwned,totals=[t.tables,t.bodiesInMemory,t.buffers,t.staging,t.commandTables,t.unclassified];
            const owned=this.#captureFull(false);
            if(owned.size!==size||this.#ambiguousOwned!==ambiguous||LINES.some((line,i)=>this.#ownedClassTotals[line]!==totals[i]))throw Error('OWNER_LEDGER_AUDIT_MISMATCH');
            return owned;
        }
        this.#onCapture?.(site,false);
        return this.#captureFull(audit);
    }
    #captureFull(audit:boolean) {
        this.#captureDepth++;
        const entryEpoch=backingEpoch(),entryGeneration=backingEpochGeneration(),entryReg=this.#regEpoch;
        const dense=this.#denseAudit||audit;
        const mayUseSkip=!audit&&this.#steps.c&&entryEpoch===this.#capturedEpoch&&entryGeneration===this.#capturedGeneration&&entryReg===this.#capturedReg;
        let completed=false;const shown:[PropertyKey,{readonly buffer:ArrayBufferLike}[]][]|undefined=this.#originOf?[]:undefined;
        try{
        for(const [name,old] of this.#providerSnapshots) if(!this.#providers.has(name)) {
            for(const buffer of old.order)this.#adjust(buffer,old.line,-1);
            this.#providerSnapshots.delete(name);this.#providerGrants.delete(name);this.#providerDeps.delete(name);this.#revalidate.delete(name);
        }
        for(const [name,read] of this.#providers) {
            const version=this.#providerVersions.get(name);
            const forced=this.#revalidate.has(name);
            if(version&&mayUseSkip&&!forced&&this.#counted.has(name)&&backingEpoch()===entryEpoch&&backingEpochGeneration()===entryGeneration&&this.#regEpoch===entryReg){
                if(!dense)continue;
                // Dense audit: every skip is checked against the reader it skipped.
                const now=version(),rec=this.#providerSnapshots.get(name);
                if(rec===undefined||rec.version!==now)throw Error('OWNER_LEDGER_AUDIT_MISMATCH');
            }
            const currentVersion=version?.();
            if(version&&(typeof currentVersion!=='number'||!Number.isSafeInteger(currentVersion)||currentVersion<0))throw Error('OWNER_LEDGER_VERSION');
            const old=this.#providerSnapshots.get(name);
            const unchanged=version!==undefined&&old!==undefined&&old.version===currentVersion;
            if(unchanged&&!dense&&!forced)continue;
            const line=this.#providerLines.get(name)??'unclassified';
            const useStamps=this.#steps.b&&old!==undefined&&!unchanged;
            const stamp=useStamps?this.#nextStamp():0;
            let k=0,inOrder=true,missing=false,nested=false;
            const seen:ArrayBufferLike[]=[],values=shown?[] as {readonly buffer:ArrayBufferLike}[]:undefined;if(shown)shown.push([name,values!]);
            this.#captureRan=false;
            try{
                for(const value of read()){
                    const b=value.buffer;values?.push(value);
                    if(audit&&version!==undefined&&((b as {resizable?:boolean}).resizable===true||(b as {growable?:boolean}).growable===true))throw Error('OWNER_LEDGER_AUDIT_MISMATCH');
                    seen.push(b);
                    if(useStamps){const s=old!.buffers.get(b);if(s===undefined)missing=true;else if(s!==stamp){old!.buffers.set(b,stamp);if(old!.order[k]!==b)inOrder=false;k++;}}
                }
            }finally{nested=this.#captureRan;this.#captureRan=true;}
            if(version&&version()!==currentVersion)throw Error('OWNER_LEDGER_VERSION_CHANGED');
            if(unchanged){
                // Dense audit of a provider whose reader says "unchanged": exactly the recorded buffers, in the recorded
                // order of first appearance on a stage-3A ledger (3A item 4: a pure reorder with the same totals is a change;
                // other ledgers compare the set as before, D7), and bytes.
                const distinct:ArrayBufferLike[]=[],once=new Set<ArrayBufferLike>();for(const b of seen)if(!once.has(b)){once.add(b);distinct.push(b);}
                if(old!.line!==line||distinct.length!==old!.buffers.size)throw Error('OWNER_LEDGER_AUDIT_MISMATCH');
                for(let i=0;i<distinct.length;i++){const b=distinct[i]!;if((this.#stage3A&&b!==old!.order[i])||!old!.buffers.has(b)||this.#ownedRefs.get(b)?.bytes!==b.byteLength)throw Error('OWNER_LEDGER_AUDIT_MISMATCH');}
                continue;
            }
            if(useStamps&&!nested&&old!.line===line&&!missing&&k===old!.buffers.size&&inOrder){
                for(const buffer of old!.order)if(this.#ownedRefs.get(buffer)!.bytes!==buffer.byteLength)this.#adjust(buffer,line,0);
                old!.version=currentVersion;
                continue;
            }
            const fresh:ArrayBufferLike[]=[],freshSet=new Set<ArrayBufferLike>();
            for(const b of seen)if(!freshSet.has(b)){freshSet.add(b);fresh.push(b);}
            if(old)for(const buffer of old.order)if(!freshSet.has(buffer)||old.line!==line)this.#adjust(buffer,old.line,-1);
            for(const buffer of fresh) {
                if(!old||!old.buffers.has(buffer)||old.line!==line)this.#adjust(buffer,line,1);
                else if(this.#ownedRefs.get(buffer)!.bytes!==buffer.byteLength)this.#adjust(buffer,line,0);
            }
            const map=new Map<ArrayBufferLike,number>();for(const b of fresh)map.set(b,0);
            this.#providerSnapshots.set(name,{buffers:map,order:fresh,line,version:currentVersion});
        }
        if(shown)this.#checkProviders(shown);
        completed=true;
        }finally{
            // 3A item 4: a failed pass leaves no trusted record behind: every provider it enumerated is read and validated
            // again by the next capture (no per-provider skip on a record that never passed validation).
            if(shown){if(completed)for(const [name] of shown)this.#revalidate.delete(name);else for(const [name] of shown)this.#revalidate.add(name);}
            this.#captureDepth--;this.#captureRan=true;
            if(completed&&backingEpoch()===entryEpoch&&backingEpochGeneration()===entryGeneration&&this.#regEpoch===entryReg){this.#capturedEpoch=entryEpoch;this.#capturedGeneration=entryGeneration;this.#capturedReg=entryReg;}
            else this.#capturedEpoch=-1;
        }
        return this.#ownedSet;
    }
    /** 3A-R05 part 2: the live owners are resolved first (every enumerated provider's new whole grants, the unchanged
     * grants of the providers this capture skipped, the wholes of active scratch scopes); then every view an enumerated
     * provider yielded is checked. Enumeration order confers no privilege. The new grants replace the old on success. */
    #checkProviders(shown:readonly [PropertyKey,readonly {readonly buffer:ArrayBufferLike}[]][]){
     const has=this.#originOf!,next=new Map<PropertyKey,ArrayBufferLike[]>();
     for(const [name,values] of shown){const grants:ArrayBufferLike[]=[];for(const v of values)if(wholeView(v)&&has(v.buffer))grants.push(v.buffer);next.set(name,grants);}
     const live=this.#liveOwners(next),deps=new Map<PropertyKey,ArrayBufferLike[]>();
     for(const [name,values] of shown){const own=next.get(name)!,needs:ArrayBufferLike[]=[];for(const v of values){this.#checkShown(v,live);if((!ArrayBuffer.isView(v)||!wholeView(v))&&!own.includes(v.buffer)&&!needs.includes(v.buffer))needs.push(v.buffer);}deps.set(name,needs);}
     // 3A item 4: a provider this capture skipped keeps its last validated views; each store they rely on must still have a
     // live whole owner now.
     for(const [name,needs] of this.#providerDeps)if(this.#providers.has(name)&&!next.has(name))for(const s of needs)if(!live.has(s))throw Error('OWNER_LEDGER_SHARED_BACKING');
     for(const [name,grants] of next)this.#providerGrants.set(name,grants);
     for(const [name,needs] of deps)this.#providerDeps.set(name,needs);
    }
    #liveOwners(next?:ReadonlyMap<PropertyKey,readonly ArrayBufferLike[]>):Set<ArrayBufferLike>{
     const has=this.#originOf!,live=new Set<ArrayBufferLike>();
     for(const [name,grants] of this.#providerGrants)if(this.#providers.has(name)&&!next?.has(name))for(const s of grants)live.add(s);
     if(next)for(const grants of next.values())for(const s of grants)live.add(s);
     for(const scope of this.#scratch)for(const v of scope.buffers)if(wholeView(v)&&has(v.buffer))live.add(v.buffer);
     return live;
    }
    #checkShown(v:{readonly buffer:ArrayBufferLike},live:ReadonlySet<ArrayBufferLike>){
     // 3A item 4 (PSEUDOCODE-06 A1: "Bare gateway {buffer} records refer to a live checked borrow. A bare record alone
     // supplies no grant."): a whole view needs its recorded origin; a bare record, like a subview, needs a live whole owner.
     const store=v.buffer;if(ArrayBuffer.isView(v)&&wholeView(v)){if(!this.#originOf!(store))throw Error('OWNER_LEDGER_SHARED_BACKING');}
     else if(!live.has(store))throw Error('OWNER_LEDGER_SHARED_BACKING');
     // then, a slot view this ledger issued is valid only while its lease is (same slot generation): a
     // view kept from an earlier scope is refused even when its slab, reused, is live and granted now (a view of a dropped
     // slab is refused above, as before).
     // The check is keyed by store and offset, not by the view object: a view the ledger did not issue (a subview, or any
     // other alias of a slot) is bound, the first time it is shown, to the slot issued at its store and offset then, and
     // is valid only while that slot's lease (its generation) is; so an alias shown while live and shown again after the
     // same store and offset were reissued is refused too.
     const slot=ArrayBuffer.isView(v)?this.#slotOf(v):undefined;if(slot!==undefined){try{slot.assertLive();}catch{throw Error('OWNER_LEDGER_STALE_SLOT');}}
    }
    /** the lease a shown view is bound to (test build, stage-3A only): the issuing lease of a slot view, else, at the first
     * sight of an alias, the lease last issued at the store and offset range that holds it. */
    #slotOf(v:ArrayBufferView):SlabSlot|undefined{
     const views=this.#slotViews;if(views===undefined)return undefined;let slot=views.get(v);if(slot!==undefined)return slot;
     const issued=this.#slotsByStore!.get(v.buffer);if(issued===undefined)return undefined;
     const at=v.byteOffset,end=at+v.byteLength;let found=issued.get(at);
     if(found===undefined||end>at+found.length){found=undefined;for(const [start,entry] of issued)if(start<=at&&end<=start+entry.length){found=entry;break;}}
     if(found===undefined)return undefined;slot=found.slot;views.set(v,slot);return slot;
    }
    /** 3A-R05 part 2: every view of every active scratch scope, checked inside each sample before any value is observed. */
    #checkScratch(){if(this.#scratch.length===0)return;const live=this.#liveOwners();for(const scope of this.#scratch)for(const v of scope.buffers)this.#checkShown(v,live);}

 /** Only for synchronous reads that cannot mutate backing. Validate exact identities on exit. */
 /** MEM-01 stage 1 audit: for every versioned provider whose version still equals the recorded one, walk it in
  * full (the pre-stage-1 algorithm) and require exactly the recorded buffer identities and byte lengths, and no
  * resizable buffer. Any difference means a provider changed without changing its counter: fail closed. Runs
  * before every externally consumable report (snapshot, classifiedAllocationSamples, classifiedBacking) and as a
  * backstop during replay. A provider whose version moved is simply re-walked by the next capture. */
 audit():void{this.#captureOwned(true,'audit');}
 withStableBacking<T>(operation:()=>T):T{
  if(this.#dynamicProviders)return operation();
  if(this.#stableOwned)return operation();
  const owned=new Set(this.#captureOwned(false,'stableEntry'));let bytes=0;for(const b of owned)bytes=add(bytes,b.byteLength);this.#stableOwnedBytes=bytes;this.#stableOwned=owned;this.#stableMembership=this.#ownedMembership;
  // 3B S2: the frame pins the slab set. Growth inside it takes a counted dedicated fallback, and a slab drop waits until
  // the exit check below has run. 3B S4: the same for every index's page chunks (a fallback page; drops and clears wait).
  this.#slabs.pin();pinPageChunks();
  let result:T|undefined,failed=false,primary:unknown;
  try{result=operation();}catch(error){failed=true;primary=error;}
  this.#stableOwned=undefined;this.#stableOwnedBytes=0;if(this.#scopeBasis===owned)this.#scopeBasis=undefined;
  const more:unknown[]=[];
  try{const after=this.#captureOwned(false,'stableExit');let afterBytes=0;for(const b of after)afterBytes=add(afterBytes,b.byteLength);if(afterBytes!==bytes||after.size!==owned.size||[...after].some(b=>!owned.has(b)))throw Error('OWNER_LEDGER_STABLE_BACKING_CHANGED');}
  catch(error){if(failed&&this.#stage3A)more.push(error);else{primary=failed?new AggregateError([primary,error],'OWNER_LEDGER_READ_AND_VALIDATION_FAILED'):error;failed=true;}}
  // the scratch unpin, the page unpin and a pending pool close each get their own attempt (a failure
  // in one never leaves a pin set or a close unrequested). The body's error stays primary; later failures are attached in
  // order; with no body error, the first cleanup failure is thrown with the rest attached.
  try{this.#slabs.unpin();}catch(error){more.push(error);}
  try{unpinPageChunks();}catch(error){more.push(error);}
  try{this.#closeSlabsWhenIdle();}catch(error){more.push(error);}
  if(failed)throwWithCleanup(primary,more,'OWNER_LEDGER_READ_AND_VALIDATION_FAILED');
  if(more.length!==0)throwWithCleanup(more[0],more.slice(1),'OWNER_LEDGER_READ_AND_VALIDATION_FAILED');
  return result as T;
 }
 readonly #scratch:ScopeRow[]=[];
 readonly #resident=new Map<string,number>();
 #temporary=0;#temporaryPeak=0;
 #historicalOutputs=0;#historicalOutputRecordsPeak=0;#historicalOutputBodyBytesPeak=0;
 #trials=0;#untrackedTrialWrites=0;
 #phase:'idle'|'event'|'refused'|'closed'='idle';#currentProjectionPeak=0;#ownedBackingPeak=0;#combinedBackingPeak=0;#scratchBackingPeak=0;#textBoundPeak=0;#scopes=0;#maxScopes=0;
 /** Sampling is part of the scope: no throwing provider may retain a temporary registration or raw scratch row. */
 #sampledScope<T>(operation:()=>T,cleanup:()=>void):T{
   let result:T|undefined,failed=false,primary:unknown,started=false;
   // 3A item 3 (review 3A-01): on a stage-3A ledger an exit-sample or cleanup error after a failed operation is attached
   // to the operation's own error (throwWithCleanup), which stays primary; other ledgers keep today's aggregates (D7).
   const more:unknown[]=[],later=(error:unknown,context:string)=>{if(failed&&this.#stage3A)more.push(error);else{primary=failed?new AggregateError([primary,error],context):error;failed=true;}};
   try{this.#sampleQuiet();started=true;result=operation();}catch(error){failed=true;primary=error;}
   if(started)try{this.#sampleQuiet();}catch(error){later(error,'OWNER_LEDGER_OPERATION_AND_SAMPLE_FAILED');}
   try{cleanup();}catch(error){later(error,'OWNER_LEDGER_SCOPE_AND_CLEANUP_FAILED');}
   if(failed)throwWithCleanup(primary,more,'OWNER_LEDGER_SCOPE_FAILED');return result as T;
 }
 withProvider<T>(provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,operation:()=>T,line:BackingLine='unclassified'):T{if(this.#stableOwned)throw Error('OWNER_LEDGER_STABLE_BACKING_MUTATION');const key=Symbol('query');this.#providers.set(key,provider);this.#providerLines.set(key,line);this.#registrationsChanged();this.#temporary++;this.#temporaryPeak=Math.max(this.#temporaryPeak,this.#temporary);return this.#sampledScope(operation,()=>{this.#temporary--;this.#unregister(key);});}
 /** 3A-R09 (PSEUDOCODE-06 A2; S3-03): a temporary provider with an exact counter (the scan's buffers). It is registered
  * counted for the scope only; on every exit, also when the entry or exit sample throws, it is unregistered. */
 withCountedProvider<T>(provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,version:()=>number,operation:()=>T,line:BackingLine='unclassified'):T{if(this.#stableOwned)throw Error('OWNER_LEDGER_STABLE_BACKING_MUTATION');const key=Symbol('counted query');this.registerCounted(key,provider,version,line);this.#temporary++;this.#temporaryPeak=Math.max(this.#temporaryPeak,this.#temporary);return this.#sampledScope(operation,()=>{this.#temporary--;this.#unregister(key);});}
 /** 3A-R09 (PSEUDOCODE-06 A2 unregister): the provider, its line, reader, counted key, grants and snapshot references go;
  * the registrations change. */
 #unregister(key:PropertyKey){this.#providers.delete(key);this.#providerLines.delete(key);this.#providerVersions.delete(key);this.#counted.delete(key);this.#providerGrants.delete(key);this.#providerDeps.delete(key);this.#revalidate.delete(key);this.#registrationsChanged();const old=this.#providerSnapshots.get(key);if(old){for(const buffer of old.order)this.#adjust(buffer,old.line,-1);this.#providerSnapshots.delete(key);}}
 /** Delivered output highwater only: no retained output/object-width or current-residency claim. */
 observeHistoricalOutput(records:number,bodyBytes:number){safe(records);safe(bodyBytes);this.#historicalOutputs=add(this.#historicalOutputs,1);this.#historicalOutputRecordsPeak=Math.max(this.#historicalOutputRecordsPeak,records);this.#historicalOutputBodyBytesPeak=Math.max(this.#historicalOutputBodyBytesPeak,bodyBytes);}
 nextTrial(){this.#trials=add(this.#trials,1);return this.#trials;}
 /** Logical representation sizes are separate from physical backing and heap totals. */
 readonly #retainedRepresentations=new Map<string,{read:()=>unknown;last:unknown;bytes:number;peak:number}>();
 registerRetainedRepresentation(name:string,read:()=>unknown){if(this.#retainedRepresentations.has(name))throw Error('OWNER_LEDGER_PROVIDER');this.#retainedRepresentations.set(name,{read,last:undefined,bytes:0,peak:0});}
 retainedRepresentationSamples(){const rows:Record<string,Readonly<{currentBytes:number;peakBytes:number}>>={};for(const [name,row] of this.#retainedRepresentations){const value=row.read();if(value!==row.last){const bytes=value===undefined?0:representationByteCount(value);if(bytes===undefined)throw Error('OWNER_LEDGER_REPRESENTATION');row.bytes=bytes;row.last=value;}row.peak=Math.max(row.peak,row.bytes);rows[name]=Object.freeze({currentBytes:row.bytes,peakBytes:row.peak});}return Object.freeze(rows);}
 readonly #externalText=new Map<string,{read:()=>number;line:BackingLine}>();
 registerTextBound(name:string,read:()=>number,line:BackingLine){if(this.#externalText.has(name))throw Error('OWNER_LEDGER_PROVIDER');this.#externalText.set(name,{read,line});}
 #dynamicProviders=false;
 /** External synchronous buffers may change inside a read frame; never cache their identities. */
 registerDynamic(name:string,provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,line:BackingLine){this.register(name,provider,line);this.#dynamicProviders=true;}
 register(name:PropertyKey,provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,line:BackingLine='unclassified'){if(this.#stableOwned)throw Error('OWNER_LEDGER_STABLE_BACKING_MUTATION');if(this.#providers.has(name))throw Error('OWNER_LEDGER_PROVIDER');this.#providers.set(name,provider);this.#providerLines.set(name,line);this.#registrationsChanged();}
 begin(){if(this.#phase!=='idle'||this.#rows.size)throw Error('OWNER_LEDGER_PHASE');this.#phase='event';}
 track(bucket:Bucket,key:string,value:unknown){if(this.#phase!=='event')throw Error('OWNER_LEDGER_PHASE');const bytes=representationByteCount(value);if(bytes===undefined)throw Error('OWNER_LEDGER_REPRESENTATION');this.#trackBytes(bucket,key,bytes);}
 #trackBytes(bucket:Bucket,key:string,bytes:number){const id=bucket+'\0'+key,old=this.#rows.get(id);this.#totals[bucket]=add(this.#totals[bucket],bytes-(old?.bytes??0));this.#rows.set(id,{bucket,bytes});this.#peaks[bucket]=Math.max(this.#peaks[bucket],this.#totals[bucket]);this.#currentProjectionPeak=Math.max(this.#currentProjectionPeak,this.#totals.newbornProjection+this.#totals.writtenProjection);}
 trackForkRecord(key:string, bytes:number) {
   if(this.#phase!=='event'){this.#untrackedTrialWrites=add(this.#untrackedTrialWrites,1);return;}
   this.#trackBytes('forkCanonicalBody',key,bytes);
 }
 trackText(bucket:Bucket,key:string,text:string){if(this.#phase!=='event'){if(bucket==='forkCanonicalBody'){this.#untrackedTrialWrites=add(this.#untrackedTrialWrites,1);return;}throw Error('OWNER_LEDGER_PHASE');}
   this.withScratch(text,[],()=>{const id=bucket+'\0'+key,old=this.#rows.get(id),bytes=Buffer.byteLength(text);this.#totals[bucket]=add(this.#totals[bucket],bytes-(old?.bytes??0));this.#rows.set(id,{bucket,bytes});this.#peaks[bucket]=Math.max(this.#peaks[bucket],this.#totals[bucket]);this.#currentProjectionPeak=Math.max(this.#currentProjectionPeak,this.#totals.newbornProjection+this.#totals.writtenProjection);}, 'staging');
 }
 release(bucket:Bucket,key:string){const id=bucket+'\0'+key,row=this.#rows.get(id);if(row){this.#totals[bucket]-=row.bytes;this.#rows.delete(id);}}
 releaseProjection(key:string){this.release('newbornProjection',key);this.release('writtenProjection',key);}
 releaseBucket(bucket:Bucket){for(const [id,row]of this.#rows)if(row.bucket===bucket){this.#rows.delete(id);this.#totals[bucket]-=row.bytes;}}
 residentDelta(kind:string,delta:number){if(resident.has(kind))this.#resident.set(kind,add(this.#resident.get(kind)??0,delta));}
 withScratch<T>(text:string,buffers:readonly {readonly buffer:ArrayBufferLike}[],operation:()=>T,line:BackingLine='unclassified'):T{
   // The scope totals run on stage-3A ledgers only. An option-off ledger keeps the pre-totals scope: the caller's list (not
   // copied), no totals bookkeeping at entry or exit, and every outermost sample walks the scopes (D7).
   const totals=this.#stage3A,row:ScopeRow=totals?this.#scopeRow(text,buffers,line):{textUnits:text.length,buffers,line};this.#scratch.push(row);if(totals)this.#scopeAdd(row);this.#scopes++;this.#maxScopes=Math.max(this.#maxScopes,this.#scratch.length);
   // 3A item 4: in the test build, the end of a scope that showed a whole dedicated store revokes that grant: the next
   // capture is a full one, which checks every skipped provider's dependencies again.
   return this.#sampledScope(operation,()=>{const top=this.#scratch.pop();if(totals&&top!==undefined)this.#scopeRemove(top);if(top!==row)throw Error('OWNER_LEDGER_SCRATCH_ORDER');if(this.#originOf&&row.buffers.some(v=>wholeView(v)))this.#capturedEpoch=-1;});
 }
 /** 3B S2 (3B note 01 §2.2-§2.5; RULINGS-09 Q2, Q3): this ledger's scratch slab pool. Allocation is the same on every
  * ledger (D7). A bounded-staging ledger registers the counted provider 'slabPool' (line buffers, whole slabs; its version
  * moves only when a slab is added or dropped), and its grants make slot views live subviews. It is registered by the
  * first withScratchSlots outside a stable frame; a slab can only be added there (a frame pins the set), so no slab
  * exists unregistered. A ledger with both options off registers nothing: a slab counts only while a scope shows a slot, and the
  * empty reserve is untracked (D40-S3a-1): at most one empty 16 KiB slab per width (8) per slot line (2, SlotLine), so at
  * most 256 KiB. */
 readonly #slabs=new SlabPool();
 #slabsRegistered=false;#slabScopes=0;#slabCloseDue=false;
 /** on a stage-3A ledger in the test build (where every
  * shown view is checked), the lease of each slot view this ledger issued; a view whose lease has ended is refused. */
 readonly #slotViews:WeakMap<object,SlabSlot>|undefined;
 /** with it (same build and option), the lease last issued at each store and byte offset, with its length. */
 readonly #slotsByStore:WeakMap<ArrayBufferLike,Map<number,{slot:SlabSlot;length:number}>>|undefined;
 /** The pool's census (slabs, reserve, live slots, fallbacks): the oracle for the slab-changed ledger figures (Q3). */
 slabCensus(){return this.#slabs.census();}
 /** 3B note 01 §2.4: copies each source (a string as UTF-8, or bytes) into its own slot, writing every byte, and runs
  * operation with the slot views shown by one scratch scope on line. Every slot is released on every exit, after the
  * scope has ended. The operation must not return or keep a view. A closed ledger copies into dedicated stores.
  * 3B S3a: a number source is a zero-filled slot of that many bytes, for a value the operation encodes in place (every
  * byte is written: the pool zero-fills a fresh or reused slot, as Buffer.alloc does). Slots come from the partition of
  * their line, so a slab is only ever shown on one line.
  * with then, the same slots are shown by two scopes one after the other, never nested: operation
  * runs in the first (it counts text), then in the second (no text); its result is then's. Slots are released after both. */
 withScratchSlots<T>(text:string,sources:readonly (string|Uint8Array|number)[],line:SlotLine,operation:(views:readonly Buffer[])=>T,then?:(views:readonly Buffer[])=>T):T{
   // a third line would add a third partition and its reserve (384 KiB in all); refused before any work.
   if(line!=='buffers'&&line!=='staging')throw RangeError('OWNER_LEDGER_SLOT_LINE');
   if(this.boundedStaging&&!this.#slabsRegistered&&this.#stableOwned===undefined&&!this.#slabs.closed&&!this.#slabCloseDue)this.#registerSlabProvider();
   const leases:SlabSlot[]=[],views:Buffer[]=[];let result:T|undefined,failed=false,primary:unknown;
   this.#slabScopes++;
   try{
     for(const source of sources){
       if(this.#slabs.closed||this.#slabCloseDue){views.push(typeof source==='number'?dedicatedBuffer(source):stagingBuffer(source));continue;}
       const length=typeof source==='number'?source:typeof source==='string'?Buffer.byteLength(source,'utf8'):source.byteLength,lease=this.#slabs.allocate(length,LINES.indexOf(line));leases.push(lease);
       const view=lease.view;if(this.#slotViews!==undefined){this.#slotViews.set(view,lease);let issued=this.#slotsByStore!.get(view.buffer);if(issued===undefined){issued=new Map();this.#slotsByStore!.set(view.buffer,issued);}issued.set(view.byteOffset,{slot:lease,length:view.byteLength});}if(typeof source==='string'){if(view.write(source,0,length,'utf8')!==length)throw Error('STAGING_BUFFER_WRITE');}else if(typeof source!=='number')view.set(source);
       views.push(view);
     }
     result=this.withScratch(text,views,()=>operation(views),line);
     if(then!==undefined)result=this.withScratch('',views,()=>then(views),line);
   }catch(error){failed=true;primary=error;}
   // Release only after the scope has ended; the pool itself closes only once every slab scope is gone.
   const more:unknown[]=[];for(const lease of leases)try{lease.release();}catch(error){more.push(error);}
   this.#slabScopes--;try{this.#closeSlabsWhenIdle();}catch(error){more.push(error);}
   if(failed)throwWithCleanup(primary,more,'OWNER_LEDGER_SCOPE_FAILED');
   if(more.length!==0)throwWithCleanup(more[0],more.slice(1),'OWNER_LEDGER_SCOPE_FAILED');
   return result as T;
 }
 /** the provider's reader and counter are made here, never inside withScratchSlots: a closure made
  * there shares that call's context (its operation, sources and views), and the long-lived provider would keep the first
  * scope's payload and stores alive for the ledger's lifetime. These close over the pool only. */
 #registerSlabProvider(){const slabs=this.#slabs;this.registerCounted('slabPool',()=>slabs.privateMemoryBuffers(),()=>slabs.memoryBackingVersion,'buffers');this.#slabsRegistered=true;}
 /** §2.4: all slabs drop at ledger close, after the final audit and sample, and only once no slab scope is active
  * and no stable frame pins them. */
 #closeSlabs(){this.#slabCloseDue=true;this.#closeSlabsWhenIdle(true);}
 /** a teardown that failed stays due, and only a close retries it (retry): a later scope or frame end
  * neither retries nor fails because of it. Meanwhile the ledger copies into dedicated stores. */
 #slabCloseFailed=false;
 #closeSlabsWhenIdle(retry=false){if(this.#slabCloseDue&&this.#slabScopes===0&&this.#stableOwned===undefined&&(retry||!this.#slabCloseFailed)){try{this.#slabs.close();}catch(error){this.#slabCloseFailed=true;if(!retry)this.#recordDeferredTeardownFailure(error);throw error;}this.#slabCloseDue=false;this.#slabCloseFailed=false;
   // after the final sample and the actual pool teardown, the slab provider goes, with its snapshot
   // (the stores the last capture saw), grants and dependencies, so the ledger keeps no closed pool's stores alive.
   if(this.#slabsRegistered){this.#slabsRegistered=false;this.#unregister('slabPool');}}}
 /** a close that ran inside a scratch scope or a stable frame recorded its outcome before the pool
  * teardown it deferred; when that teardown then fails at the scope or frame exit, the recorded outcome becomes FAILED
  * with the error attached (after any recorded ones), so the record never says ELIGIBLE over a pool still holding its
  * slabs. What the close returned is unchanged: a later close retries the teardown and returns as the first close did. */
 #recordDeferredTeardownFailure(error:unknown){const done=this.#closeRecord;if(!this.#stage3A||done===undefined||done===CLOSE_IN_PROGRESS)return;
   this.#disposition='FAILED';this.#closeRecord=Object.freeze({thrown:done.thrown,value:done.value,errors:Object.freeze([...done.errors,error])});}
 /** Public sample: today's result object. Inside the ledger, #sampleQuiet() makes the same calls without it. */
 sample(){this.#sampleDepth++;try{return this.#sampleDepth>1||!this.#steps.a?this.#sampleBaseline():this.#sampleDepth0(true)!;}catch(error){throw this.#failure(error);}finally{if(this.#sampleDepth===1&&this.#distinct.length)this.#distinct.length=0;this.#sampleDepth--;}}
 #sampleQuiet():void{
   if(this.sample!==OwnerMemoryLedger.prototype.sample){try{this.sample();}catch(error){throw this.#failure(error);}return;} // a subclass that overrides sample() is still called
   this.#sampleDepth++;try{if(this.#sampleDepth>1||!this.#steps.a)this.#sampleBaseline();else this.#sampleDepth0(false);}catch(error){throw this.#failure(error);}finally{if(this.#sampleDepth===1&&this.#distinct.length)this.#distinct.length=0;this.#sampleDepth--;}
 }
 /** Today's body (012699c :154-165), unchanged: used by nested samples and when step 2A is off. */
 #sampleBaseline(){this.#scopeCensus.baseline++;this.retainedRepresentationSamples();const owned=this.#stableOwned??this.#captureOwned(),scratch=new Set<ArrayBufferLike>();if(this.#originOf)this.#checkScratch();for(const scope of this.#scratch)for(const b of scope.buffers)scratch.add(b.buffer);
   let ownedBytes=this.#stableOwned?this.#stableOwnedBytes:0,scratchBytes=0,textBound=0;if(!this.#stableOwned)ownedBytes=Object.values(this.#ownedClassTotals).reduce((a,b)=>add(a,b),0);let combined=ownedBytes;for(const b of scratch){scratchBytes=add(scratchBytes,b.byteLength);if(!owned.has(b))combined=add(combined,b.byteLength);}for(const scope of this.#scratch)textBound=add(textBound,2*scope.textUnits);
   const classified={...this.#ownedClassTotals};const scratchLines=new Map<ArrayBufferLike,Set<BackingLine>>();
   for(const scope of this.#scratch)for(const b of scope.buffers)if(!owned.has(b.buffer)){let lines=scratchLines.get(b.buffer);if(lines===undefined){lines=new Set();scratchLines.set(b.buffer,lines);}lines.add(scope.line);}
   for(const [b,lines]of scratchLines){const known=[...lines].filter(x=>x!=='unclassified');const line=known.length===1?known[0]!:'unclassified';classified[line]=add(classified[line],b.byteLength);}
   const textByLine:Record<BackingLine,number>={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0};for(const scope of this.#scratch)textByLine[scope.line]=add(textByLine[scope.line],2*scope.textUnits);for(const {read,line} of this.#externalText.values()){const bytes=read();if(!Number.isSafeInteger(bytes)||bytes<0||Object.is(bytes,-0))throw Error('OWNER_LEDGER_TEXT_BOUND');textByLine[line]=add(textByLine[line],bytes);textBound=add(textBound,bytes);}
   this.#textCurrent=textByLine;
   for(const line of Object.keys(classified)as BackingLine[]){this.#boundedCurrent[line]=add(classified[line],textByLine[line]);this.#boundedPeaks[line]=Math.max(this.#boundedPeaks[line],this.#boundedCurrent[line]);}
   this.#classCurrent=classified;for(const line of Object.keys(classified)as BackingLine[])this.#classPeaks[line]=Math.max(this.#classPeaks[line],classified[line]);this.#classifiedSamples++;
   this.#observeBuffers?.(this.#classCurrent,this.#boundedCurrent);
   this.#ownedBackingPeak=Math.max(this.#ownedBackingPeak,ownedBytes);this.#combinedBackingPeak=Math.max(this.#combinedBackingPeak,combined);this.#scratchBackingPeak=Math.max(this.#scratchBackingPeak,scratchBytes);this.#textBoundPeak=Math.max(this.#textBoundPeak,textBound);
   return {trackedOwnedBackingBytes:ownedBytes,trackedOwnedBackingCount:owned.size,activeScratchBackingBytes:scratchBytes,ownedAndScratchBackingBytes:combined,activeTextUtf16UpperBoundBytes:textBound,activeScratchScopes:this.#scratch.length};
 }
 /** Step 2A: today's statements in today's order, with reusable storage used by the outermost sample only. The scratch
  * part is answered by the scope totals when they can answer it (stage-3A ledgers only), otherwise by today's walk
  * (#walkScratch). */
 #sampleDepth0(wantResult:boolean){
   this.#refreshRetained();
   const stable=this.#stableOwned,owned=stable??this.#captureOwned();if(this.#originOf)this.#checkScratch();
   const classified=this.#spareClass,textByLine=this.#spareText;
   let ownedBytes:number,scratchBytes:number,combined:number,textBound:number;
   if(this.#stage3A&&this.#scopeTotalsUsable(owned,stable!==undefined)){
     const totals=this.#ownedClassTotals,c=this.#scopeOnlyByClass,u=this.#scopeTextUnits;
     ownedBytes=stable?this.#stableOwnedBytes:add(add(add(add(add(add(0,totals.tables),totals.bodiesInMemory),totals.buffers),totals.staging),totals.commandTables),totals.unclassified);
     scratchBytes=this.#scopeScratchBytes;combined=add(ownedBytes,this.#scopeOnlyBytes);textBound=add(this.#scopeTextTotal,this.#scopeTextTotal);
     classified.tables=add(totals.tables,c[0]!);classified.bodiesInMemory=add(totals.bodiesInMemory,c[1]!);classified.buffers=add(totals.buffers,c[2]!);classified.staging=add(totals.staging,c[3]!);classified.commandTables=add(totals.commandTables,c[4]!);classified.unclassified=add(totals.unclassified,c[5]!);
     textByLine.tables=add(u[0]!,u[0]!);textByLine.bodiesInMemory=add(u[1]!,u[1]!);textByLine.buffers=add(u[2]!,u[2]!);textByLine.staging=add(u[3]!,u[3]!);textByLine.commandTables=add(u[4]!,u[4]!);textByLine.unclassified=add(u[5]!,u[5]!);
     this.#scopeCensus.totals++;
     if(this.#denseAudit)this.#scopeTotalsCompare(owned,stable!==undefined,ownedBytes,scratchBytes,combined,textBound,classified,textByLine);
   }else{
     this.#scopeCensus.walked++;
     this.#walkScratch(owned,stable!==undefined,classified,textByLine);
     const w=this.#walked;ownedBytes=w[0]!;scratchBytes=w[1]!;combined=w[2]!;textBound=w[3]!;
   }
   for(const {read,line} of this.#externalText.values()){const bytes=read();if(!Number.isSafeInteger(bytes)||bytes<0||Object.is(bytes,-0))throw Error('OWNER_LEDGER_TEXT_BOUND');textByLine[line]=add(textByLine[line],bytes);textBound=add(textBound,bytes);}
   this.#spareText=this.#textCurrent;this.#textCurrent=textByLine;
   addLines(this.#boundedCurrent, classified, textByLine);
   updateLinePeaks(this.#boundedPeaks, this.#boundedCurrent);
   this.#spareClass=this.#classCurrent;this.#classCurrent=classified;
   updateLinePeaks(this.#classPeaks, classified);
   this.#classifiedSamples++;
   this.#observeBuffers?.(this.#classCurrent,this.#boundedCurrent);
   this.#ownedBackingPeak=Math.max(this.#ownedBackingPeak,ownedBytes);this.#combinedBackingPeak=Math.max(this.#combinedBackingPeak,combined);this.#scratchBackingPeak=Math.max(this.#scratchBackingPeak,scratchBytes);this.#textBoundPeak=Math.max(this.#textBoundPeak,textBound);
   return wantResult?{trackedOwnedBackingBytes:ownedBytes,trackedOwnedBackingCount:owned.size,activeScratchBackingBytes:scratchBytes,ownedAndScratchBackingBytes:combined,activeTextUtf16UpperBoundBytes:textBound,activeScratchScopes:this.#scratch.length}:undefined;
 }
 /** Today's walk over the active scopes, statement for statement: the distinct stores they show, the owned bytes, the
  * scratch and combined bytes, the text bound, each scratch-only store's class by the lines it is shown on, and the text
  * per line. Results in #walked (owned, scratch, combined, text bound). */
 readonly #walked=[0,0,0,0];
 #walkScratch(owned:ReadonlySet<ArrayBufferLike>,stable:boolean,classified:Record<BackingLine,number>,textByLine:Record<BackingLine,number>):void{
   const d=this.#distinct;d.length=0;
   for(const scope of this.#scratch)for(const b of scope.buffers){const x=b.buffer;if(d.indexOf(x)<0)d.push(x);}
   let ownedBytes=stable?this.#stableOwnedBytes:0,scratchBytes=0,textBound=0;
   if(!stable){const t=this.#ownedClassTotals;ownedBytes=add(add(add(add(add(add(0,t.tables),t.bodiesInMemory),t.buffers),t.staging),t.commandTables),t.unclassified);}
   let combined=ownedBytes;for(const b of d){scratchBytes=add(scratchBytes,b.byteLength);if(!owned.has(b))combined=add(combined,b.byteLength);}
   for(const scope of this.#scratch)textBound=add(textBound,2*scope.textUnits);
   const totals=this.#ownedClassTotals;
   classified.tables=totals.tables;classified.bodiesInMemory=totals.bodiesInMemory;classified.buffers=totals.buffers;classified.staging=totals.staging;classified.commandTables=totals.commandTables;classified.unclassified=totals.unclassified;
   const lb=this.#lineBuffers,lm=this.#lineMasks;lb.length=0;lm.length=0;let odd:Map<number,string[]>|undefined;
   // Stage 2 AMEND item 1 (Astra 20261118T024202Z): the fill is inside the try, so a throwing read cannot leave a scratch
   // buffer held in the reusable list until the next sample.
   try{
   for(const scope of this.#scratch)for(const b of scope.buffers)if(!owned.has(b.buffer)){let i=lb.indexOf(b.buffer);if(i<0){i=lb.length;lb.push(b.buffer);lm.push(0);}const line=scope.line,bit=LINE_BIT[line];if(bit!==undefined&&Object.hasOwn(LINE_BIT,line))lm[i]=lm[i]!|bit;else{odd??=new Map();let l=odd.get(i);if(l===undefined){l=[];odd.set(i,l);}if(!l.includes(line))l.push(line);}}
   for(let i=0;i<lb.length;i++){
     const m=lm[i]!,extra=odd?.get(i);let line:string='unclassified';
     const knownBits=m&~32,knownCount=(knownBits&1?1:0)+(knownBits&2?1:0)+(knownBits&4?1:0)+(knownBits&8?1:0)+(knownBits&16?1:0)+(extra?.length??0);
     if(knownCount===1)line=extra?.[0]??LINES[Math.log2(knownBits)]!;
     classified[line as BackingLine]=add(classified[line as BackingLine],lb[i]!.byteLength);
   }
   textByLine.tables=0;textByLine.bodiesInMemory=0;textByLine.buffers=0;textByLine.staging=0;textByLine.commandTables=0;textByLine.unclassified=0;
   for(const scope of this.#scratch)textByLine[scope.line]=add(textByLine[scope.line],2*scope.textUnits);
   }finally{lb.length=0;lm.length=0;}
   const w=this.#walked;w[0]=ownedBytes;w[1]=scratchBytes;w[2]=combined;w[3]=textBound;
 }
 /** Dense mode: the walk over the same state must give exactly what the totals gave. */
 #scopeTotalsCompare(owned:ReadonlySet<ArrayBufferLike>,stable:boolean,ownedBytes:number,scratchBytes:number,combined:number,textBound:number,classified:Readonly<Record<BackingLine,number>>,textByLine:Readonly<Record<BackingLine,number>>){
   const c:Record<BackingLine,number>={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0},t={...c};
   this.#walkScratch(owned,stable,c,t);const w=this.#walked;
   if(w[0]!==ownedBytes||w[1]!==scratchBytes||w[2]!==combined||w[3]!==textBound||LINES.some(line=>c[line]!==classified[line]||t[line]!==textByLine[line]))throw Error('OWNER_LEDGER_AUDIT_MISMATCH');
   this.#scopeCensus.denseCompared++;
 }
 /** The scope totals: what a sample needs from the active scratch scopes, kept as reference counts that move at scope
  * entry and exit, so a sample reads no scope. Per store shown: its bytes, its references per line and its class; in all:
  * the bytes of the distinct stores, the bytes of those outside the owned set the split was built on (scratch-only) by
  * class, and the text units per line. The exact walk answers instead while a scope is excluded (a line outside LINES, or
  * a view whose store is not fixed), when the owned set is not the one the split was built on (a store entered or left it,
  * or a stable frame's set differs), when a shown store's length moved (resized, detached), when a total is not a safe
  * integer, or after an inconsistent exit; the split and lengths are then rebuilt from the stores (the counts from the
  * scopes after an inconsistency) for the next sample. In dense mode every sample the totals answer is compared with the
  * walk. */
 readonly #scopeStores=new Map<ArrayBufferLike,ScopeStore>();readonly #scopeStoreList:ScopeStore[]=[];
 #scopeScratchBytes=0;#scopeOnlyBytes=0;readonly #scopeOnlyByClass=[0,0,0,0,0,0];readonly #scopeTextUnits=[0,0,0,0,0,0];#scopeTextTotal=0;#scopeExcluded=0;
 #scopeBasis:ReadonlySet<ArrayBufferLike>|undefined;#scopeBasisMembership=-1;#scopeBroken=false;
 readonly #scopeCensus={totals:0,walked:0,excluded:0,basis:0,lengths:0,unsafe:0,rebuilt:0,denseCompared:0,baseline:0};
 /** For tests and receipts: samples answered by the scope totals and by the walk (and why), dense comparisons, nested or
  * step-off (baseline) samples, and the distinct stores and excluded scopes the totals hold now. */
 sampleArithmeticCensus(){return Object.freeze({...this.#scopeCensus,stores:this.#scopeStoreList.length,excludedScopes:this.#scopeExcluded});}
 #scopeRow(text:string,buffers:readonly {readonly buffer:ArrayBufferLike}[],line:BackingLine):ScopeRow{
   const textUnits=text.length,li=Object.hasOwn(LINE_INDEX,line)?LINE_INDEX[line]!:-1;
   if(Array.isArray(buffers)&&buffers.length===0)return {textUnits,buffers:NO_VIEWS,line,stores:li<0?undefined:NO_STORES,li};
   try{
     const views:{readonly buffer:ArrayBufferLike}[]=[],stores:ArrayBufferLike[]=[];let fixed=li>=0;
     for(const v of buffers){views.push(v);if(fixed){if(ArrayBuffer.isView(v)&&!Object.hasOwn(v,'buffer'))stores.push(v.buffer);else fixed=false;}}
     return {textUnits,buffers:views.length===0?NO_VIEWS:views,line,stores:fixed?stores:undefined,li};
   }catch{return {textUnits,buffers,line,stores:undefined,li};}
 }
 #scopeAdd(row:ScopeRow){
   const stores=row.stores;if(stores===undefined){this.#scopeExcluded++;return;}
   const li=row.li!,byClass=this.#scopeOnlyByClass,basis=this.#scopeBasis;
   this.#scopeTextUnits[li]!+=row.textUnits;this.#scopeTextTotal+=row.textUnits;
   for(let i=0;i<stores.length;i++){
     const store=stores[i]!;let s=this.#scopeStores.get(store);
     if(s===undefined){const bytes=store.byteLength;s={store,bytes,counts:[0,0,0,0,0,0],refs:0,cls:5,owned:basis!==undefined&&basis.has(store),at:this.#scopeStoreList.length};this.#scopeStores.set(store,s);this.#scopeStoreList.push(s);this.#scopeScratchBytes+=bytes;if(!s.owned)this.#scopeOnlyBytes+=bytes;}
     else if(!s.owned)byClass[s.cls]!-=s.bytes;
     s.counts[li]!++;s.refs++;s.cls=classOfCounts(s.counts);if(!s.owned)byClass[s.cls]!+=s.bytes;
   }
 }
 #scopeRemove(row:ScopeRow){
   const stores=row.stores;if(stores===undefined){this.#scopeExcluded--;return;}
   const li=row.li!,byClass=this.#scopeOnlyByClass,list=this.#scopeStoreList;
   this.#scopeTextUnits[li]!-=row.textUnits;this.#scopeTextTotal-=row.textUnits;
   for(let i=0;i<stores.length;i++){
     const store=stores[i]!,s=this.#scopeStores.get(store);
     if(s===undefined||s.counts[li]===0){this.#scopeBroken=true;continue;}
     if(!s.owned)byClass[s.cls]!-=s.bytes;
     s.counts[li]!--;s.refs--;
     if(s.refs===0){this.#scopeStores.delete(store);const last=list.pop()!;if(last!==s){list[s.at]=last;last.at=s.at;}this.#scopeScratchBytes-=s.bytes;if(!s.owned)this.#scopeOnlyBytes-=s.bytes;}
     else{s.cls=classOfCounts(s.counts);if(!s.owned)byClass[s.cls]!+=s.bytes;}
   }
 }
 /** Whether the totals answer this sample (owned: the set this sample uses; stable: inside a stable frame). */
 #scopeTotalsUsable(owned:ReadonlySet<ArrayBufferLike>,stable:boolean):boolean{
   const census=this.#scopeCensus;
   if(this.#scopeExcluded!==0){census.excluded++;return false;}
   if(this.#scopeBroken){census.rebuilt++;this.#scopeRebuild(owned);return false;}
   const basis=this.#scopeBasis,live=this.#ownedSet,m=this.#ownedMembership;
   // the split is valid on the set it was built on (the live set only at the same membership), or, inside a frame whose
   // set was taken at the live set's current membership, on the live set.
   if(!(basis===owned?owned!==live||this.#scopeBasisMembership===m:stable&&basis===live&&this.#scopeBasisMembership===m&&m===this.#stableMembership)){census.basis++;this.#scopeResplit(owned);return false;}
   const list=this.#scopeStoreList;for(let i=0;i<list.length;i++){const s=list[i]!;if(s.store.byteLength!==s.bytes){census.lengths++;this.#scopeResplit(owned);return false;}}
   if(!Number.isSafeInteger(this.#scopeScratchBytes)||!Number.isSafeInteger(2*this.#scopeTextTotal)){census.unsafe++;this.#scopeBroken=true;return false;}
   return true;
 }
 /** The owned split and the lengths, rebuilt from the stores. */
 #scopeResplit(owned:ReadonlySet<ArrayBufferLike>){
   const byClass=this.#scopeOnlyByClass;byClass.fill(0);let all=0,only=0;
   for(const s of this.#scopeStoreList){const bytes=s.store.byteLength;s.bytes=bytes;s.owned=owned.has(s.store);all+=bytes;if(!s.owned){only+=bytes;byClass[s.cls]!+=bytes;}}
   this.#scopeScratchBytes=all;this.#scopeOnlyBytes=only;this.#scopeBasis=owned;this.#scopeBasisMembership=this.#ownedMembership;
 }
 /** Everything rebuilt from the active scopes. */
 #scopeRebuild(owned:ReadonlySet<ArrayBufferLike>){
   this.#scopeStores.clear();this.#scopeStoreList.length=0;this.#scopeTextUnits.fill(0);this.#scopeTextTotal=0;this.#scopeExcluded=0;this.#scopeScratchBytes=0;this.#scopeOnlyBytes=0;this.#scopeOnlyByClass.fill(0);this.#scopeBroken=false;this.#scopeBasis=undefined;
   for(const row of this.#scratch)this.#scopeAdd(row);
   this.#scopeResplit(owned);
 }
 /** The state updates of retainedRepresentationSamples (:133) without its result object. */
 #refreshRetained(){for(const row of this.#retainedRepresentations.values()){const value=row.read();if(value!==row.last){const bytes=value===undefined?0:representationByteCount(value);if(bytes===undefined)throw Error('OWNER_LEDGER_REPRESENTATION');row.bytes=bytes;row.last=value;}row.peak=Math.max(row.peak,row.bytes);}}
 /** AMEND-S1 item 2: the backstop audit runs on every 8,192nd commit (DESIGN-02 s2.6), not in a caller's loop. */
 #commits=0;
 commit(){if(this.#phase!=='event')throw Error('OWNER_LEDGER_PHASE');this.#commits=this.#commits>=Number.MAX_SAFE_INTEGER?1:this.#commits+1;if(this.#commits%8192===0)this.audit();this.#sampleQuiet();this.#rows.clear();for(const k of Object.keys(this.#totals)as Bucket[])this.#totals[k]=0;this.#phase='idle';}
 refuse(){if(this.#phase!=='closed')this.#phase='refused';this.#poisoned=true;this.sample();} // Retain live staging evidence until owner dispose, never pretend rollback.
 /** 3A-R11 (S3-02; PSEUDOCODE-06 A2 close; TESTS-06 A6). On a stage-3A ledger the first close releases the rows as today,
  * then runs the audit and the final sample under first-error collection: the audit error stays primary and later errors
  * are attached in order (throwWithCleanup); any error marks the ledger FAILED at once. The outcome is recorded; a
  * repeated close does no fallible work and returns, or rethrows, that outcome. Other ledgers close exactly as before. */
 close(){if(this.#stage3A){this.#closeStage3A();return;}this.#rows.clear();for(const k of Object.keys(this.#totals)as Bucket[])this.#totals[k]=0;this.#phase='closed';if(this.#workFiles.size!==0){this.#workFileUncertain=true;this.#workFiles.clear();}
   // the option-off order and primary error are kept (audit, then sample, the first failure thrown,
   // a failed audit skips the sample as before); the pool teardown is requested after them on every exit, and its own
   // failure is attached to that error (or thrown, when the final observations succeeded). A teardown that failed stays
   // due and only a close retries it; the ledger copies into dedicated stores meanwhile.
   let failed=false,primary:unknown;const more:unknown[]=[];
   try{this.audit();this.sample();}catch(error){failed=true;primary=error;}
   try{this.#closeSlabs();}catch(error){if(failed)more.push(error);else{failed=true;primary=error;}}
   if(failed)throwWithCleanup(primary,more,'OWNER_LEDGER_CLOSE_FAILED');}
 #closeStage3A(){
   const done=this.#closeRecord;if(done!==undefined){
     // a repeated close changes no recorded outcome. Its only work is a pool teardown that the first
     // close could not finish (deferred work is kept until it completes); a failure of that retry is attached to the
     // recorded error.
     if(this.#slabCloseDue)try{this.#closeSlabsWhenIdle(true);}catch(error){if(done.thrown)throwWithCleanup(done.value,[error],'OWNER_LEDGER_CLOSE_FAILED');throw error;}
     if(done.thrown)throw done.value;return;}this.#closeRecord=CLOSE_IN_PROGRESS;this.#disposition='CLOSING';
   const errors:unknown[]=[];const attempt=(action:()=>void)=>{try{action();}catch(error){errors.push(error);this.#disposition='FAILED';}};
   // 3A item 5 (review 3A-01; PSEUDOCODE-06 A2 close: "reconcile/audit, release head rows/accounting and take the final
   // sample"): the audit runs first, over the live rows and registrations; only then are the rows and work-file
   // registrations released. A registered work file still outstanding at close is an unresolved duty: a latched ledger
   // then closes FAILED, never ELIGIBLE.
   attempt(()=>this.audit());
   this.#rows.clear();for(const k of Object.keys(this.#totals)as Bucket[])this.#totals[k]=0;this.#phase='closed';const unresolved=this.#workFiles.size!==0;if(unresolved){this.#workFileUncertain=true;this.#workFiles.clear();}
   attempt(()=>this.sample());
   // the pool teardown is one more recorded step (first error primary, later ones attached).
   attempt(()=>this.#closeSlabs());
   if(errors.length===0){this.#disposition=!this.#eligible?'INELIGIBLE':this.#poisoned||unresolved?'FAILED':'ELIGIBLE';this.#closeRecord=CLOSED_OK;
     // the seal decision is the last step, after every fallible one: a passed CLOSE, nothing active, poisoned or closed
     // unverified, and registered = closed sealed + closed empty = accounting retirements.
     if(this.#disposition==='ELIGIBLE'&&this.#sealEntries!==undefined)this.#sealed=this.#closePassed!==0&&this.#sealEntries.size===0&&this.#sealPoisoned===0&&this.#sealClosedUnverified===0&&this.#sealRegistered===this.#sealClosedSealed+this.#sealClosedEmpty&&this.#sealRegistered===this.#workFilesRetired&&this.#workFilesRegistered===this.#workFilesRetired;
     this.#sealReadout();this.#residentReadout();return;}
   try{throwWithCleanup(errors[0],errors.slice(1),'OWNER_LEDGER_CLOSE_FAILED');}catch(thrown){this.#closeRecord=Object.freeze({thrown:true,value:thrown,errors:Object.freeze(errors)});this.#sealReadout();this.#residentReadout();throw thrown;}
 }
 /** 3A-R11: a nested owner that borrowed this ledger. A stage-3A ledger is left open: the nested owner drops only its
  * lease, and the first (recorded) close and the end check stay with the outer owner. Other ledgers close as before. */
 closeAsNestedOwner(){if(!this.#stage3A)this.close();}
 /** 3A-R12 (Fable F2): seal eligibility is latched only where the format-2 route is established (history-facts-held-owner),
  * only on an open stage-3A ledger that has not failed. In 3A it is only recorded, for the 3B registry. */
 latchSealEligibility(){if(this.#stage3A&&this.#disposition==='OPEN'&&!this.#poisoned)this.#eligible=true;}
 /** 3A (ruling D7; Coordinator correction on R09 scope, 18 Nov): whether this ledger has the private stage-3A option. Owners
  * register the 3A counted providers only on such a ledger; on any other ledger they register exactly as before 3A. */
 get stage3A():boolean{return this.#stage3A;}
 /** Common custody poison: the owner failed; an eligible ledger can then only close as FAILED. Never throws. */
 poison(){this.#poisoned=true;}
 /** The recorded final disposition (stage-3A ledgers; 'UNRECORDED' otherwise) and the close errors in order. */
 closeOutcome():Readonly<{disposition:LedgerDisposition;errors:readonly unknown[]}>{const r=this.#closeRecord;return Object.freeze({disposition:this.#disposition,errors:r===undefined?Object.freeze([]):r.errors});}
 /** Canonical source-kind body tally. Not heap/current process residency; capture only on the live completed owner. */
 /** Current owned allocations only. Scratch/text and command providers remain explicit gaps. */
 classifiedBacking(){this.settle();const owned=this.#captureOwned(true,'report');return Object.freeze({scope:'CURRENT_OWNED_BACKING_ONLY',complete:false,totals:Object.freeze({...this.#ownedClassTotals}),allocatedBytes:Object.values(this.#ownedClassTotals).reduce((a,b)=>add(a,b),0),buffers:owned.size,ambiguousBuffers:this.#ambiguousOwned});}
 #largestStagedBody = 0;
 #publishSlot: ReturnType<OwnerMemoryLedger['operandSlot']> | undefined;
 /** Reserved before the first bounded publication, even when live staging uses all of L. */
 publicationByte():Buffer { return this.#publishSlot!.reserve(1); }
 noteRecordBody(bytes: number): void {
   if (this.boundedStaging && bytes > this.#largestStagedBody) {
     this.#publishSlot ??= this.operandSlot('packet publication',1);
     this.#largestStagedBody = bytes;
   }
 }
 get stagingCap(): number | undefined {
   return this.#largestStagedBody ? 3 * this.#largestStagedBody : undefined;
 }
 stagingRoom(): number {
   const cap = this.stagingCap;
   const current=cap!==undefined||this.#auditStagingPolls?this.currentStagingBytes():0;
   return cap===undefined?Infinity:cap-current;
 }
 /** Live staging, including external text such as the pending logical rows. */
 currentStagingBytes():number{
   const owned=this.#stableOwned??this.#captureOwned();
   let amount=this.#ownedClassTotals.staging;
   if(this.#stage3A && this.#scopeTotalsUsable(owned,this.#stableOwned!==undefined)) {
     amount+=this.#scopeOnlyByClass[3]!+2*this.#scopeTextUnits[3]!;
   } else {
     // Unusual views and option-off scopes have no cached split. Walk their identities only.
     const classes=new Map<ArrayBufferLike,number>();
     for(const row of this.#scratch){
       if(row.line==='staging')amount+=2*row.textUnits;
       for(const v of row.buffers)if(!owned.has(v.buffer))
         classes.set(v.buffer,(classes.get(v.buffer)??0)|(LINE_BIT[row.line]! & 31));
     }
     for(const [b,mask] of classes)if(mask===LINE_BIT.staging)amount+=b.byteLength;
   }
   for(const {line,read} of this.#externalText.values())if(line==='staging')amount=add(amount,read());
   if(this.#auditStagingPolls){
     this.#sampleBaseline();
     if(this.#boundedCurrent.staging!==amount)throw Error('OWNER_LEDGER_STAGING_TOTAL');
   }
   return amount;
 }
 classifiedAllocationSamples(){this.settle();this.#sampleQuiet();this.audit();return Object.freeze({scope:'OWNED_AND_SCOPED_BUFFER_SAMPLES',complete:false,current:Object.freeze({...this.#classCurrent}),peaks:Object.freeze({...this.#classPeaks}),textUtf16Bounds:Object.freeze({...this.#textCurrent}),bufferAndTextBounds:Object.freeze({...this.#boundedCurrent}),bufferAndTextPeaks:Object.freeze({...this.#boundedPeaks}),samples:this.#classifiedSamples,textUtf16UpperBoundBytesPeak:this.#textBoundPeak,limitations:Object.freeze(['Only registered/scoped buffers are covered','Text is a two-byte-per-code-unit bound, not a heap measurement; buffer-only totals remain separate','Unclassified allocations are not silently assigned'])});}

 residentPopulationBodyBytes(){let total=0;for(const bytes of this.#resident.values())total=add(total,bytes);return total;}
 snapshot(){this.settle();this.#captureOwned(true,'report');return Object.freeze({version:'mem01-private-owner-ledger/1',complete:false,retainedRepresentationBytes:this.retainedRepresentationSamples(),historicalOutputsObserved:this.#historicalOutputs,historicalOutputRecordsPeak:this.#historicalOutputRecordsPeak,historicalOutputCanonicalBodyBytesPeak:this.#historicalOutputBodyBytesPeak,phase:this.#phase,temporaryProvidersActive:this.#temporary,temporaryProvidersPeak:this.#temporaryPeak,trialsCreated:this.#trials,untrackedTrialWrites:this.#untrackedTrialWrites,...this.sample(),trackedOwnedBackingBytesPeak:this.#ownedBackingPeak,ownedAndScratchBackingBytesPeak:this.#combinedBackingPeak,scratchBackingBytesPeak:this.#scratchBackingPeak,textUtf16UpperBoundBytesPeak:this.#textBoundPeak,scratchScopesObserved:this.#scopes,maxConcurrentScratchScopes:this.#maxScopes,stagedRepresentationRows:this.#rows.size,...this.#totals,newbornProjectionBytesPeak:this.#peaks.newbornProjection,writtenProjectionBytesPeak:this.#peaks.writtenProjection,logicalDeltaBytesPeak:this.#peaks.logicalDelta,forkCanonicalBodyBytesPeak:this.#peaks.forkCanonicalBody,factsBytesPeak:this.#peaks.facts,pinnedReadRepresentationBytesPeak:this.#peaks.pinnedRead,combinedProjectionBytesPeak:this.#currentProjectionPeak,residentPopulationRecordBodyBytes:this.residentPopulationBodyBytes()});}
}
