// Test support (MEM-01 Stage 2, T-LED-02/03/04): the owner-memory ledger at 012699c, byte-for-byte except this header
// and the import path. The baseline of the Stage 2 parity oracle. Do not edit.
import {representationByteCount} from '../../src/representation-byte-count.ts';
/** Private partial ledger. Counts are not a memory/1 result, admission, or JS heap census. */
export type BackingLine='tables'|'bodiesInMemory'|'buffers'|'staging'|'commandTables'|'unclassified';
export type Bucket='newbornProjection'|'writtenProjection'|'logicalDelta'|'facts'|'forkCanonicalBody'|'pinnedRead';
export const RESIDENT_POPULATION_KINDS=Object.freeze(['authority','budget','ownerKeyEpoch','witnessBinding','witnessPolicy','storageGeneration','storageSlot','recordRetention','genesis','historyVersion'] as const);
const resident=new Set<string>(RESIDENT_POPULATION_KINDS);
function safe(n:number):number{if(!Number.isSafeInteger(n)||n<0)throw Error('OWNER_LEDGER_COUNT');return n;}
const add=(a:number,b:number)=>safe(a+b);
type Row={bucket:Bucket;bytes:number};
export class OwnerMemoryLedger {
 readonly #workFiles=new Map<object,()=>Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>>();
 #gatewayMetadataFiles=0;
 #workFileCompactions=0;
 recordWorkFileCompaction(){this.#workFileCompactions=add(this.#workFileCompactions,1);this.#workFileVersion=add(this.#workFileVersion,1);}
 /** Registered-file fields only; caller must capture at its settled boundary before cleanup. */
 settledWorkFileValues(){const input=this.workFileInputs();if(input.dependencyInputs.dependencyUnaccountedFiles!==0)throw Error('OWNER_WORKFILE_DEPENDENCIES_INCOMPLETE');return Object.freeze({...input.values,workFileLiveBytes:input.dependencyInputs.knownDependencyLiveBytes,workFileCompactions:this.#workFileCompactions});}

 #workFileRetiredBytes=0;#workFilesRegistered=0;#workFilesRetired=0;#workFileVersion=0;#workFileUncertain=false;#workFileSampling=false;
 registerWorkFile(read:()=>Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>,kind:'core'|'gateway-metadata'='core'){
   if(kind==='gateway-metadata')this.#gatewayMetadataFiles=add(this.#gatewayMetadataFiles,1);
   const token=Object.create(null) as object;this.#workFiles.set(token,read);this.#workFilesRegistered=add(this.#workFilesRegistered,1);this.#workFileVersion=add(this.#workFileVersion,1);let released=false;
   return Object.freeze({changed:()=>{if(released)throw Error('OWNER_WORKFILE_RELEASED');this.#workFileVersion=add(this.#workFileVersion,1);},closed:(length:number)=>{if(released)return;safe(length);this.#workFileRetiredBytes=add(this.#workFileRetiredBytes,length);this.#workFiles.delete(token);this.#workFilesRetired=add(this.#workFilesRetired,1);this.#workFileVersion=add(this.#workFileVersion,1);released=true;},uncertain:()=>{this.#workFileUncertain=true;this.#workFileVersion=add(this.#workFileVersion,1);}});
 }
 /** Physical registered Core and Gateway metadata files. Semantic live/compaction
  * bookkeeping are not supplied, so this is never a complete memory/1 ledger. */
 workFileInputs(){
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
    #providerSnapshots = new Map<PropertyKey,{buffers:Set<ArrayBufferLike>;line:BackingLine;version:number|undefined}>();
    #ownedRefs = new Map<ArrayBufferLike,{counts:number[];bytes:number}>();
    #ownedSet = new Set<ArrayBufferLike>();
    #lineNames:readonly BackingLine[] = ['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
    registerVersioned(name:string, provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>, version:()=>number, line:BackingLine) {
        this.register(name, provider, line);
        this.#providerVersions.set(name, version);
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
            this.#ownedRefs.set(buffer,entry);this.#ownedSet.add(buffer);
        }
        const index=this.#lineNames.indexOf(line);
        entry.counts[index]=(entry.counts[index]??0)+delta;
        if(entry.counts[index]!<0)throw Error('OWNER_LEDGER_REFERENCE');
        if(entry.counts.every(n=>n===0)) {
            this.#ownedRefs.delete(buffer);this.#ownedSet.delete(buffer);return;
        }
        entry.bytes=buffer.byteLength;
        const current=this.#classOf(entry.counts);
        this.#ownedClassTotals[current.line]=add(this.#ownedClassTotals[current.line],entry.bytes);
        if(current.ambiguous)this.#ambiguousOwned++;
    }
    #captureOwned() {
        for(const [name,old] of this.#providerSnapshots) if(!this.#providers.has(name)) {
            for(const buffer of old.buffers)this.#adjust(buffer,old.line,-1);
            this.#providerSnapshots.delete(name);
        }
        for(const [name,read] of this.#providers) {
            const version=this.#providerVersions.get(name);
            const currentVersion=version?.();
            if(version&&(typeof currentVersion!=='number'||!Number.isSafeInteger(currentVersion)||currentVersion<0))throw Error('OWNER_LEDGER_VERSION');
            const old=this.#providerSnapshots.get(name);
            if(version&&old&&old.version===currentVersion)continue;
            const line=this.#providerLines.get(name)??'unclassified';
            const buffers=new Set<ArrayBufferLike>();
            for(const value of read())buffers.add(value.buffer);
            if(version&&version()!==currentVersion)throw Error('OWNER_LEDGER_VERSION_CHANGED');
            if(old)for(const buffer of old.buffers)if(!buffers.has(buffer)||old.line!==line)this.#adjust(buffer,old.line,-1);
            for(const buffer of buffers) {
                if(!old||!old.buffers.has(buffer)||old.line!==line)this.#adjust(buffer,line,1);
                else if(this.#ownedRefs.get(buffer)!.bytes!==buffer.byteLength)this.#adjust(buffer,line,0);
            }
            this.#providerSnapshots.set(name,{buffers,line,version:currentVersion});
        }
        return this.#ownedSet;
    }

 /** Only for synchronous reads that cannot mutate backing. Validate exact identities on exit. */
 withStableBacking<T>(operation:()=>T):T{
  if(this.#dynamicProviders)return operation();
  if(this.#stableOwned)return operation();
  const owned=new Set(this.#captureOwned());let bytes=0;for(const b of owned)bytes=add(bytes,b.byteLength);this.#stableOwnedBytes=bytes;this.#stableOwned=owned;
  let result:T|undefined,failed=false,primary:unknown;
  try{result=operation();}catch(error){failed=true;primary=error;}
  this.#stableOwned=undefined;this.#stableOwnedBytes=0;
  try{const after=this.#captureOwned();let afterBytes=0;for(const b of after)afterBytes=add(afterBytes,b.byteLength);if(afterBytes!==bytes||after.size!==owned.size||[...after].some(b=>!owned.has(b)))throw Error('OWNER_LEDGER_STABLE_BACKING_CHANGED');}
  catch(error){primary=failed?new AggregateError([primary,error],'OWNER_LEDGER_READ_AND_VALIDATION_FAILED'):error;failed=true;}
  if(failed)throw primary;return result as T;
 }
 readonly #scratch:{textUnits:number;buffers:readonly {readonly buffer:ArrayBufferLike}[];line:BackingLine}[]=[];
 readonly #resident=new Map<string,number>();
 #temporary=0;#temporaryPeak=0;
 #historicalOutputs=0;#historicalOutputRecordsPeak=0;#historicalOutputBodyBytesPeak=0;
 #trials=0;#untrackedTrialWrites=0;
 #phase:'idle'|'event'|'refused'|'closed'='idle';#currentProjectionPeak=0;#ownedBackingPeak=0;#combinedBackingPeak=0;#scratchBackingPeak=0;#textBoundPeak=0;#scopes=0;#maxScopes=0;
 /** Sampling is part of the scope: no throwing provider may retain a temporary registration or raw scratch row. */
 #sampledScope<T>(operation:()=>T,cleanup:()=>void):T{
   let result:T|undefined,failed=false,primary:unknown,started=false;
   try{this.sample();started=true;result=operation();}catch(error){failed=true;primary=error;}
   if(started)try{this.sample();}catch(error){primary=failed?new AggregateError([primary,error],'OWNER_LEDGER_OPERATION_AND_SAMPLE_FAILED'):error;failed=true;}
   try{cleanup();}catch(error){primary=failed?new AggregateError([primary,error],'OWNER_LEDGER_SCOPE_AND_CLEANUP_FAILED'):error;failed=true;}
   if(failed)throw primary;return result as T;
 }
 withProvider<T>(provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,operation:()=>T,line:BackingLine='unclassified'):T{if(this.#stableOwned)throw Error('OWNER_LEDGER_STABLE_BACKING_MUTATION');const key=Symbol('query');this.#providers.set(key,provider);this.#providerLines.set(key,line);this.#temporary++;this.#temporaryPeak=Math.max(this.#temporaryPeak,this.#temporary);return this.#sampledScope(operation,()=>{this.#providers.delete(key);this.#providerLines.delete(key);this.#temporary--;const old=this.#providerSnapshots.get(key);if(old){for(const buffer of old.buffers)this.#adjust(buffer,old.line,-1);this.#providerSnapshots.delete(key);}});}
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
 register(name:string,provider:()=>Iterable<{readonly buffer:ArrayBufferLike}>,line:BackingLine='unclassified'){if(this.#stableOwned)throw Error('OWNER_LEDGER_STABLE_BACKING_MUTATION');if(this.#providers.has(name))throw Error('OWNER_LEDGER_PROVIDER');this.#providers.set(name,provider);this.#providerLines.set(name,line);}
 begin(){if(this.#phase!=='idle'||this.#rows.size)throw Error('OWNER_LEDGER_PHASE');this.#phase='event';}
 track(bucket:Bucket,key:string,value:unknown){if(this.#phase!=='event')throw Error('OWNER_LEDGER_PHASE');const bytes=representationByteCount(value);if(bytes===undefined)throw Error('OWNER_LEDGER_REPRESENTATION');this.#trackBytes(bucket,key,bytes);}
 #trackBytes(bucket:Bucket,key:string,bytes:number){const id=bucket+'\0'+key,old=this.#rows.get(id);this.#totals[bucket]=add(this.#totals[bucket],bytes-(old?.bytes??0));this.#rows.set(id,{bucket,bytes});this.#peaks[bucket]=Math.max(this.#peaks[bucket],this.#totals[bucket]);this.#currentProjectionPeak=Math.max(this.#currentProjectionPeak,this.#totals.newbornProjection+this.#totals.writtenProjection);}
 trackText(bucket:Bucket,key:string,text:string){if(this.#phase!=='event'){if(bucket==='forkCanonicalBody'){this.#untrackedTrialWrites=add(this.#untrackedTrialWrites,1);return;}throw Error('OWNER_LEDGER_PHASE');}
   this.withScratch(text,[],()=>{const id=bucket+'\0'+key,old=this.#rows.get(id),bytes=Buffer.byteLength(text);this.#totals[bucket]=add(this.#totals[bucket],bytes-(old?.bytes??0));this.#rows.set(id,{bucket,bytes});this.#peaks[bucket]=Math.max(this.#peaks[bucket],this.#totals[bucket]);this.#currentProjectionPeak=Math.max(this.#currentProjectionPeak,this.#totals.newbornProjection+this.#totals.writtenProjection);}, 'staging');
 }
 release(bucket:Bucket,key:string){const id=bucket+'\0'+key,row=this.#rows.get(id);if(row){this.#totals[bucket]-=row.bytes;this.#rows.delete(id);}}
 releaseProjection(key:string){this.release('newbornProjection',key);this.release('writtenProjection',key);}
 releaseBucket(bucket:Bucket){for(const [id,row]of this.#rows)if(row.bucket===bucket){this.#rows.delete(id);this.#totals[bucket]-=row.bytes;}}
 residentDelta(kind:string,delta:number){if(resident.has(kind))this.#resident.set(kind,add(this.#resident.get(kind)??0,delta));}
 withScratch<T>(text:string,buffers:readonly {readonly buffer:ArrayBufferLike}[],operation:()=>T,line:BackingLine='unclassified'):T{
   const row={textUnits:text.length,buffers,line};this.#scratch.push(row);this.#scopes++;this.#maxScopes=Math.max(this.#maxScopes,this.#scratch.length);
   return this.#sampledScope(operation,()=>{if(this.#scratch.pop()!==row)throw Error('OWNER_LEDGER_SCRATCH_ORDER');});
 }
 sample(){this.retainedRepresentationSamples();const owned=this.#stableOwned??this.#captureOwned(),scratch=new Set<ArrayBufferLike>();for(const scope of this.#scratch)for(const b of scope.buffers)scratch.add(b.buffer);
   let ownedBytes=this.#stableOwned?this.#stableOwnedBytes:0,scratchBytes=0,textBound=0;if(!this.#stableOwned)ownedBytes=Object.values(this.#ownedClassTotals).reduce((a,b)=>add(a,b),0);let combined=ownedBytes;for(const b of scratch){scratchBytes=add(scratchBytes,b.byteLength);if(!owned.has(b))combined=add(combined,b.byteLength);}for(const scope of this.#scratch)textBound=add(textBound,2*scope.textUnits);
   const classified={...this.#ownedClassTotals};const scratchLines=new Map<ArrayBufferLike,Set<BackingLine>>();
   for(const scope of this.#scratch)for(const b of scope.buffers)if(!owned.has(b.buffer)){let lines=scratchLines.get(b.buffer);if(lines===undefined){lines=new Set();scratchLines.set(b.buffer,lines);}lines.add(scope.line);}
   for(const [b,lines]of scratchLines){const known=[...lines].filter(x=>x!=='unclassified');const line=known.length===1?known[0]!:'unclassified';classified[line]=add(classified[line],b.byteLength);}
   const textByLine:Record<BackingLine,number>={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0};for(const scope of this.#scratch)textByLine[scope.line]=add(textByLine[scope.line],2*scope.textUnits);for(const {read,line} of this.#externalText.values()){const bytes=read();if(!Number.isSafeInteger(bytes)||bytes<0||Object.is(bytes,-0))throw Error('OWNER_LEDGER_TEXT_BOUND');textByLine[line]=add(textByLine[line],bytes);textBound=add(textBound,bytes);}
   this.#textCurrent=textByLine;
   for(const line of Object.keys(classified)as BackingLine[]){this.#boundedCurrent[line]=add(classified[line],textByLine[line]);this.#boundedPeaks[line]=Math.max(this.#boundedPeaks[line],this.#boundedCurrent[line]);}
   this.#classCurrent=classified;for(const line of Object.keys(classified)as BackingLine[])this.#classPeaks[line]=Math.max(this.#classPeaks[line],classified[line]);this.#classifiedSamples++;
   this.#ownedBackingPeak=Math.max(this.#ownedBackingPeak,ownedBytes);this.#combinedBackingPeak=Math.max(this.#combinedBackingPeak,combined);this.#scratchBackingPeak=Math.max(this.#scratchBackingPeak,scratchBytes);this.#textBoundPeak=Math.max(this.#textBoundPeak,textBound);
   return {trackedOwnedBackingBytes:ownedBytes,trackedOwnedBackingCount:owned.size,activeScratchBackingBytes:scratchBytes,ownedAndScratchBackingBytes:combined,activeTextUtf16UpperBoundBytes:textBound,activeScratchScopes:this.#scratch.length};
 }
 commit(){if(this.#phase!=='event')throw Error('OWNER_LEDGER_PHASE');this.sample();this.#rows.clear();for(const k of Object.keys(this.#totals)as Bucket[])this.#totals[k]=0;this.#phase='idle';}
 refuse(){if(this.#phase!=='closed')this.#phase='refused';this.sample();} // Retain live staging evidence until owner dispose, never pretend rollback.
 close(){this.#rows.clear();for(const k of Object.keys(this.#totals)as Bucket[])this.#totals[k]=0;this.#phase='closed';if(this.#workFiles.size!==0){this.#workFileUncertain=true;this.#workFiles.clear();}this.sample();}
 /** Canonical source-kind body tally. Not heap/current process residency; capture only on the live completed owner. */
 /** Current owned allocations only. Scratch/text and command providers remain explicit gaps. */
 classifiedBacking(){const owned=this.#captureOwned();return Object.freeze({scope:'CURRENT_OWNED_BACKING_ONLY',complete:false,totals:Object.freeze({...this.#ownedClassTotals}),allocatedBytes:Object.values(this.#ownedClassTotals).reduce((a,b)=>add(a,b),0),buffers:owned.size,ambiguousBuffers:this.#ambiguousOwned});}
 classifiedAllocationSamples(){this.sample();return Object.freeze({scope:'OWNED_AND_SCOPED_BUFFER_SAMPLES',complete:false,current:Object.freeze({...this.#classCurrent}),peaks:Object.freeze({...this.#classPeaks}),textUtf16Bounds:Object.freeze({...this.#textCurrent}),bufferAndTextBounds:Object.freeze({...this.#boundedCurrent}),bufferAndTextPeaks:Object.freeze({...this.#boundedPeaks}),samples:this.#classifiedSamples,textUtf16UpperBoundBytesPeak:this.#textBoundPeak,limitations:Object.freeze(['Only registered/scoped buffers are covered','Text is a two-byte-per-code-unit bound, not a heap measurement; buffer-only totals remain separate','Unclassified allocations are not silently assigned'])});}

 residentPopulationBodyBytes(){let total=0;for(const bytes of this.#resident.values())total=add(total,bytes);return total;}
 snapshot(){return Object.freeze({version:'mem01-private-owner-ledger/1',complete:false,retainedRepresentationBytes:this.retainedRepresentationSamples(),historicalOutputsObserved:this.#historicalOutputs,historicalOutputRecordsPeak:this.#historicalOutputRecordsPeak,historicalOutputCanonicalBodyBytesPeak:this.#historicalOutputBodyBytesPeak,phase:this.#phase,temporaryProvidersActive:this.#temporary,temporaryProvidersPeak:this.#temporaryPeak,trialsCreated:this.#trials,untrackedTrialWrites:this.#untrackedTrialWrites,...this.sample(),trackedOwnedBackingBytesPeak:this.#ownedBackingPeak,ownedAndScratchBackingBytesPeak:this.#combinedBackingPeak,scratchBackingBytesPeak:this.#scratchBackingPeak,textUtf16UpperBoundBytesPeak:this.#textBoundPeak,scratchScopesObserved:this.#scopes,maxConcurrentScratchScopes:this.#maxScopes,stagedRepresentationRows:this.#rows.size,...this.#totals,newbornProjectionBytesPeak:this.#peaks.newbornProjection,writtenProjectionBytesPeak:this.#peaks.writtenProjection,logicalDeltaBytesPeak:this.#peaks.logicalDelta,forkCanonicalBodyBytesPeak:this.#peaks.forkCanonicalBody,factsBytesPeak:this.#peaks.facts,pinnedReadRepresentationBytesPeak:this.#peaks.pinnedRead,combinedProjectionBytesPeak:this.#currentProjectionPeak,residentPopulationRecordBodyBytes:this.residentPopulationBodyBytes()});}
}
