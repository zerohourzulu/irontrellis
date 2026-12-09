import {withNativeOwner} from './native-buffer-owner.ts';
import {LEDGER} from '#test-seams';
import {ownSeam} from './seam-read.ts';
import {openPreparedFactsReplay} from './history-facts-prepared-replay.ts';
import {finishCommandMemoryReport} from './history-memory-report.ts';
import {takeExperimentalOrdinaryReport} from './experimental-command-memory.ts';
import {createHistoryFactsQueries} from './history-facts-queries.ts';
import {openFactsMinimumPolicy} from './history-facts-minimum-policy.ts';
import {openOrdinaryHeldReplay} from './ordinary-held-replay.ts';
/** Private format-2 factory under integration. No public export or memory qualification claim. */
import {fstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {EngineError} from './errors.ts';
import {captureData} from './input.ts';
import {captureHistoryFactsHeldInput,type CapturedHistoryFactsInput} from './history-facts-held-input.ts';
import {capturePositions} from './history-facts-inputs.ts';
import {assertHistoryFactsMayOpen} from './history-facts-writer-fence.ts';
import {snapshotAnchorChunks,snapshotBorrowedAnchors,openInspectAnchorBacking} from './history-facts-anchor-stream.ts';
import {streamBorrowedCompanion} from './history-facts-companion-stream.ts';
import {HEAD_ATTESTATION_VERSION_2} from './signer.ts';
import {openCombinedReplaySession,type CombinedReplaySession} from './combined-replay-session.ts';
import type {CombinedReplayOptions} from './replay-held-combined-owner.ts';
import {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import type {WorkFile} from './s1/work-file.ts';
import {BackingVersion} from './backing-version.ts';
import {parseInspectPin,judgeInspectReplay} from './store.ts';
import type {AnchorTarget,AnchorEntrySequence} from './anchor.ts';
import {openOfflineFactsWitnessSession,type WitnessSession} from './witness-session.ts';
import {parseInspectWitnessReadEvidence,parseInspectWitnessReadSource} from './witness-state.ts';
import {capacityOf} from './capacity.ts';
import {historyVersionSetOf} from './state.ts';
import {storageGenerationView} from './state.ts';
import {summarizeDutiesInReads} from './history-facts-duty-summary.ts';
import {captureAdmittedCallsInput} from './admitted-call-pages.ts';
import {captureRecordReadSelector,projectRecordReadFacts} from './record-read-facts.ts';
import type {ContentHash} from './types.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
const fields=['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs']as const;
const unavailable=(reason:string):never=>{throw new EngineError('READ_UNAVAILABLE',reason,{reason});};
const changed=(source:'history'|'anchors',message='borrowed source changed during facts lifetime'):never=>{throw new EngineError('HISTORY_CONFLICT',message,{reason:'COMPANION_CHANGED_DURING_RUN',source});};
const hash=(bytes:Uint8Array)=>createHash('sha256').update(bytes).digest('hex');
const text=(value:Readonly<{bytes:Uint8Array}>|undefined)=>value===undefined?undefined:Buffer.from(value.bytes.buffer,value.bytes.byteOffset,value.bytes.byteLength).toString('utf8');
type InternalFactsAcquisition=Readonly<{openMinimumPolicy?:(ledger?:OwnerMemoryLedger)=>ReturnType<typeof openFactsMinimumPolicy>}>;
/** heldNotes (f21, Windows): the F parent's ACL-note buffers, read before this ledger existed; counted with the held input's bytes. */
export function openHeldHistoryFacts(input:unknown,options:CombinedReplayOptions&Readonly<{workParent:string;heldNotes?:readonly Uint8Array[]}>,acquisition:InternalFactsAcquisition={}){
 // MR-147 (f20 item 4): the default ledger is built here, before the native-owner wrapper, so a library open charges its
 // native operands to its own ledger as the command route does. The owner still closes only a ledger it created: until
 // openHeld adopts it (where it used to be built), a failure closes it here, the open error staying primary.
 const owned=options.memoryLedger===undefined?new OwnerMemoryLedger({stage3A:true}):undefined,adoption={adopted:false};
 try{return withNativeOwner(owned??options.memoryLedger,()=>openHeld(input,options,acquisition,owned,adoption));}
 catch(error){if(owned===undefined||adoption.adopted)throw error;const more:unknown[]=[];try{owned.close();}catch(e){more.push(e);}return throwWithCleanup(error,more,'FACTS_OPEN_AND_CLOSE_FAILED');}
}
function openHeld(input:unknown,options:CombinedReplayOptions&Readonly<{workParent:string;heldNotes?:readonly Uint8Array[]}>,acquisition:InternalFactsAcquisition,owned:OwnerMemoryLedger|undefined,adoption:{adopted:boolean}){
 assertHistoryFactsMayOpen();let captured=captureHistoryFactsHeldInput(input);const label='held history';
 const descriptors=[captured.history,...(captured.companions.anchors?[captured.companions.anchors]:[])];
 const sourceOf=(file:typeof captured.history)=>file===descriptors[0]?'history':'anchors';
 const originals=descriptors.map(f=>{const stat=fstatSync(f.fd,{bigint:true});if(!stat.isFile()||stat.size!==BigInt(f.size))changed(sourceOf(f));return stat;});
 const stable=()=>{descriptors.forEach((f,i)=>{const current=fstatSync(f.fd,{bigint:true});if(!fields.every(k=>originals[i]![k]===current[k]))changed(sourceOf(f));});};
 const ownsLedger=owned!==undefined,ledger=owned??options.memoryLedger!;adoption.adopted=true;let replay:CombinedReplaySession|undefined,anchor:ReturnType<typeof snapshotBorrowedAnchors>|undefined,backing:ReturnType<typeof openInspectAnchorBacking>|undefined,witness:ReturnType<typeof openOfflineFactsWitnessSession>|undefined;
 let replacement:typeof anchor;
 const copiedBuffers:Uint8Array[]=[];for(const name of ['pin','witness','migrated']as const){const value=captured.companions[name];if(value)copiedBuffers.push(value.bytes);}
 for(const note of options.heldNotes??[])copiedBuffers.push(note);
 let retainedWitnessText:string|undefined;
 // 3A-R09: installed after the initial population; on a stage-3A ledger counted (and still dynamic for stable frames), its
 // counter moving on release; on any other ledger registered exactly as before 3A (ruling D7).
 const companionVersion=new BackingVersion();
 // 3A item 5 (review 3A-01): on a stage-3A ledger these registrations and the first sample run inside the cleanup block
 // below (a failure there releases the captured bytes, poisons and closes as any open failure). Other ledgers: unchanged.
 const registerCompanions=()=>{if(ledger.stage3A)ledger.registerCounted('heldCompanionBytes',()=>copiedBuffers,()=>companionVersion.value,'buffers',true);else ledger.registerDynamic('heldCompanionBytes',()=>copiedBuffers,'buffers');
 ledger.registerTextBound('heldWitnessText',()=>2*(retainedWitnessText?.length??0),'buffers');ledger.sample();};
 if(!ledger.stage3A)registerCompanions();
 const releaseCapturedBytes=()=>{if(copiedBuffers.length!==0){copiedBuffers.length=0;companionVersion.bump();}captured=Object.freeze({...captured,companions:Object.freeze({})});};
 // the work files this owner's components hold, gathered from them (the replay owner and the two anchor work stores),
 // never from the ledger: the OPEN and CLOSE seal points compare them with the registry. The witness session and the
 // minimum policy hold no work file.
 const claims=function*():IterableIterator<WorkFile>{if(replay!==undefined)yield* replay.workFiles();if(anchor!==undefined)yield* anchor.workFiles();if(backing!==undefined)yield* backing.workFiles();};
 // the CLOSE seal point (an eligible, healthy owner only; a failed or ordinary one does nothing) runs before any
 // resource closes; every closer below runs whatever it reports.
 let policy:ReturnType<typeof openFactsMinimumPolicy>|undefined;let closed=false;const cleanup=()=>{const errors:unknown[]=[];for(const close of [()=>ledger.sealPoint('CLOSE',claims),()=>witness?.close(),()=>policy?.close(),()=>replay?.close(),()=>replacement?.close(),()=>anchor?.close(),()=>backing?.close(),()=>{if(errors.length!==0)ledger.poison();if(ownsLedger)ledger.close();}])try{close();}catch(e){errors.push(e);}witness=undefined;replay=undefined;anchor=undefined;replacement=undefined;backing=undefined;retainedWitnessText=undefined;releaseCapturedBytes();return errors;};
 const close=()=>{if(closed)return;closed=true;const errors=withNativeOwner(ledger,cleanup);if(errors.length)throwWithCleanup(errors[0],errors.slice(1),'FACTS_CLOSE_FAILED');};
 try{
  if(ledger.stage3A)registerCompanions();
  const companions:Record<string,Readonly<{bytes:number;sha256:string}>>=Object.create(null);
  for(const name of ['pin','witness','migrated']as const){const value=captured.companions[name];if(value)companions[name]=Object.freeze({bytes:value.bytes.length,sha256:hash(value.bytes)});}
  if(captured.companions.anchors){anchor=snapshotBorrowedAnchors(captured.companions.anchors,captured.companions.anchors.label,options.workParent,{},ledger);companions.anchors=anchor.identity();}
  let pin:ReturnType<typeof parseInspectPin>,pinFailure:EngineError|undefined;
  try{const pinText=text(captured.companions.pin);pin=ledger.withScratch(pinText??'',[],()=>parseInspectPin(pinText,captured.companions.pin?.label??label+'.head'),'buffers');}catch(e){if(e instanceof EngineError&&e.code==='ROLLBACK_DETECTED')pinFailure=e;else throw e;}
  // Retain the validated first snapshot (including a syntax refusal) until the
  // replacement is ready. Equal-byte staging failures still need H10's judgment.
  let planningEntries:AnchorEntrySequence|undefined;
  let planningFailure:EngineError|undefined;
  try{planningEntries=anchor?.validate();}catch(e){if(e instanceof EngineError&&e.code==='ANCHOR_LOG_UNREADABLE')planningFailure=e;else throw e;}
  function* roots(){
   const attestation=pin?.attestation,position=attestation?.head?.position;
   if(attestation?.version===HEAD_ATTESTATION_VERSION_2&&typeof position==='number'&&Number.isSafeInteger(position)&&position>=0)yield position;
   for(const entry of planningEntries??[]){
    if(entry.attestation.version===HEAD_ATTESTATION_VERSION_2)yield entry.attestation.head.position;
   }
  }
  let pendingStagingFailure:{error:unknown}|undefined;
  const judgmentLogs=():readonly AnchorTarget[]=>{
   const file=captured.companions.anchors;
   let entries:AnchorEntrySequence|undefined,anchorFailure:EngineError|undefined;
   if(file!==undefined){
    const size=fstatSync(file.fd).size;
    const first=companions.anchors!;
    if(size!==first.bytes)changed('anchors','history companion changed during run');
    const source={fd:file.fd,size};
    let verified=false;
    const checkDigest=(second:ReturnType<typeof streamBorrowedCompanion>)=>{
     if(second.sha256!==first.sha256)changed('anchors');
     verified=true;
    };
    let readStarted=false;
    const planning=anchor!;
    try{
     replacement=snapshotAnchorChunks((stage,chunkBytes)=>{
      readStarted=true;
      let stagingFailure:{error:unknown}|undefined;
      const second=streamBorrowedCompanion(source,chunk=>{
       if(stagingFailure!==undefined)return;
       try{stage(chunk);}catch(error){stagingFailure={error};}
      },chunkBytes,ledger,'anchors');
      checkDigest(second);
      if(stagingFailure!==undefined)throw stagingFailure.error;
      return second;
     },file.label,options.workParent,{
      // Judgment traverses the validated replacement lazily. If its work file
      // fails later, finish that traversal from the identical planning bytes.
      onEntryReadError(index,error){
       pendingStagingFailure??={error};
       return planning.entryAt(index);
      },
     },ledger);
     entries=replacement.validate();
    }catch(error){
     // Snapshot setup can fail before the descriptor has been read at all.
     if(!readStarted)checkDigest(streamBorrowedCompanion(source,()=>{},8192,ledger,'anchors'));
     if(!verified)throw error;
     pendingStagingFailure={error};
     entries=planningEntries;
     anchorFailure=planningFailure;
    }
    planningEntries=undefined;
   }
   return [Object.freeze({kind:'local' as const,name:'local-head-file',location:file?.label??label+'.anchors',
    async submit(){return unavailable('READ_ONLY');},entries(){if(anchorFailure!==undefined)throw anchorFailure;return entries;}})];
  };
  const opened=openPreparedFactsReplay(captured.history.fd,{...options,memoryLedger:ledger,plannedRoots:roots(),storeOptions:{...options.storeOptions,tempParent:options.workParent}},
   {label,...(captured.historyId===undefined?{}:{historyId:captured.historyId}),pin,pinFailure,logs:judgmentLogs,migrationText:()=>text(captured.companions.migrated),backing:()=>{backing=openInspectAnchorBacking(options.workParent,{},ledger);return backing.backing;}});
  // the ordinary route never seals: its files (the anchors work file made above) close plainly.
  if(opened.kind!=='FORMAT2'){ledger.declineSeal();const ordinaryInput=captured;close();return openOrdinaryFacts(ordinaryInput,stable,acquisition);}
  // the format-2 route: eligibility is latched here, after the replay, and the OPEN seal point sweeps every work file.
  replay=opened.session;
  // Judgment has consumed the second snapshot. Keep the planning snapshot as
  // the owner's live file and retire the transient replacement before OPEN.
  if(replacement!==undefined){
   try{replacement.close();}catch(error){pendingStagingFailure??={error};}
   replacement=undefined;
  }
  ledger.latchSealEligibility();ledger.sealPoint('OPEN',claims);const owner=replay,judgement=opened.judgement;
  // 3A item 2 (review 3A-01; F2; R11/R12): after the format-2 route is established, a failure of this owner's own checks
  // (descriptors, policy, witness, its reads) poisons the ledger at the first failure, before the error propagates; a
  // caller's own input error (checked before) does not. Pre-route handling is unchanged.
  // Review 3A-02 finding 1: on a stage-3A ledger the owner keeps its first failure (a presence record) and every later guarded
  // call rethrows that same value; the record covers the guards, the reads, the result accounting and the reports. A
  // caller's input is validated before this boundary. Other ledgers: the poison only (ruling D7).
  let ownerFailure:{value:unknown}|undefined;
  const ownFailure=<T>(check:()=>T):T=>{if(ledger.stage3A&&ownerFailure!==undefined)throw ownerFailure.value;try{return check();}catch(error){if(ledger.stage3A&&ownerFailure===undefined)ownerFailure={value:error};ledger.poison();throw error;}};
  const checkedStable=()=>ownFailure(stable);
  let remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED'='NOT_REQUIRED';
  let current:Parameters<Parameters<CombinedReplaySession['withRead']>[0]>[0]|undefined;
  const witnessRead=<T>(fn:()=>T)=>owner.withRead(state=>{current=state;try{return fn();}finally{current=undefined;}});
  if(captured.witness==='OFFLINE'){
   const witnessText=retainedWitnessText=text(captured.companions.witness),witnessLabel=captured.companions.witness?.label??label+'.witness.json';
   policy=(acquisition.openMinimumPolicy??openFactsMinimumPolicy)(ledger);const minimum=policy.document;
   witness=openOfflineFactsWitnessSession({path:label,inspect:true,validateLikeWriter:true,state:()=>current,signer:()=>undefined,
    async locked(){return unavailable('READ_ONLY');},async completePending(){return unavailable('READ_ONLY');},
    readWitnessState:()=>parseInspectWitnessReadEvidence(witnessText,witnessLabel),readInspectWitnessSource:()=>parseInspectWitnessReadSource(witnessText,witnessLabel),readMinimumPolicy:()=>minimum});
   witnessRead(()=>{witness!.opened();witness!.guardRead(current);remoteWitnessCheck=witness!.remoteWitnessCheck();});
  }
  stable();
  if(pendingStagingFailure!==undefined)throw pendingStagingFailure.error;
  const identityData=owner.withRead(state=>captureData({historyId:owner.eventMetadata(0).recordHash,head:state.head,events:owner.scan.lineCount,bytes:owner.scan.size,sha256:owner.scan.digest,admissions:state.intentAdmissions.size,format:state.format,versionSet:historyVersionSetOf(state),domain:state.genesis.domain,companions,pinnedHeadStatus:judgement.pinnedHeadStatus,remoteWitnessCheck,loadedBy:'FULL_REPLAY'}));
  const identity=Object.freeze(Object.assign(Object.create(null),identityData,{companions:Object.freeze(Object.assign(Object.create(null),(identityData as {companions:object}).companions))}));
  const guard=()=>{if(closed)unavailable('FACTS_CLOSED');ownFailure(()=>{stable();policy?.guard();if(witness)witnessRead(()=>witness!.guardRead(current));});};
  releaseCapturedBytes();ledger.sample();
  const queries=createHistoryFactsQueries(owner,guard,checkedStable,identity as {historyId:ContentHash;head:import('./types.ts').HistoryHead;bytes:number;sha256:string},captured.storageBinding,ledger,ownFailure);
  ownSeam(LEDGER,'pass')?.(ledger,()=>owner.memoryInputs().values);
  return Object.freeze({kind:'FORMAT2' as const,
   identity(){guard();return identity;},
   storage(){guard();return ownFailure(()=>captured.storageBinding===undefined?null:owner.withRead(state=>storageGenerationView(state,{slot:captured.storageBinding!.slot,id:captured.storageBinding!.id})));},
   positions(input:unknown){if(closed)unavailable('FACTS_CLOSED');const values=capturePositions(input);guard();return ownFailure(()=>{const result=Object.freeze(values.map(position=>Object.freeze({position,hash:position>=owner.scan.lineCount?null:owner.eventMetadata(position).recordHash})));stable();return result;});},
   admittedCalls:queries.admittedCalls,capacity:queries.capacity,dutySummary:queries.dutySummary,
   recordReads:queries.recordReads,issued:queries.issued,
   memory(){
    guard();return ownFailure(()=>{const replay=owner.memoryInputs(),sample=ledger.classifiedAllocationSamples();
    if(sample.bufferAndTextPeaks.unclassified!==0)throw new EngineError('READ_UNAVAILABLE','unclassified facts allocation',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
    const values:Record<string,number>={...replay.values,commandListEntries:0};
    for(const line of ['tables','bodiesInMemory','buffers','staging','commandTables']as const)values[line]=sample.bufferAndTextPeaks[line];
    return finishCommandMemoryReport('verify','BOUNDED',values);});
   },
   memoryInputs(){guard();return ownFailure(()=>owner.memoryInputs());},
   memoryCoverage(){
    guard();return ownFailure(()=>{const replay=owner.memoryInputs(),sample=ledger.classifiedAllocationSamples();
    const values:Record<string,number>={...replay.values,commandListEntries:0};
    for(const line of ['tables','bodiesInMemory','buffers','staging','commandTables']as const)values[line]=sample.bufferAndTextPeaks[line];
    const preview=finishCommandMemoryReport('verify','BOUNDED',values);
    return Object.freeze({complete:false as const,publicationEligible:false as const,scope:'CORE_FACTS_ONLY' as const,
     unclassifiedBytes:sample.bufferAndTextPeaks.unclassified,values:Object.freeze(values),preview,
     limitations:Object.freeze(['Registered/scoped allocation coverage is not yet qualified','Caller command collections are outside this Core owner','Command must sample RSS again after cleanup','Same-head MEM acceptance has not run'])});});
   },
   allocationInputs(){guard();return ownFailure(()=>Object.freeze({backing:ledger.classifiedBacking(),samples:ledger.snapshot()}));},close,
  });
 }catch(e){closed=true;ledger.poison();throwWithCleanup(e,cleanup(),'FACTS_AND_CLOSE_FAILED');}
}

/** Same full ordinary replay, with captured companion bytes and borrowed descriptors. */
function openOrdinaryFacts(input:CapturedHistoryFactsInput,stable:()=>void,acquisition:InternalFactsAcquisition){
 const storageBinding=input.storageBinding;
 const companionBytes:Partial<Record<'pin'|'migrated'|'witness',Uint8Array>>={};
 for(const name of ['pin','migrated','witness']as const){const value=input.companions[name];if(value!==undefined&&(name!=='witness'||input.witness!==false))companionBytes[name]=value.bytes;}
 const policy=input.witness===false?undefined:(acquisition.openMinimumPolicy??openFactsMinimumPolicy)();
 let owner:ReturnType<typeof openOrdinaryHeldReplay>;
 try{owner=openOrdinaryHeldReplay(input.history.fd,{label:'held history',companionBytes,witnessMode:input.witness,...(input.historyId===undefined?{}:{historyId:input.historyId}),
  ...(policy?.descriptor===undefined?{}:{minimumPolicy:policy.descriptor}),
  ...(input.companions.anchors===undefined?{}:{anchors:{fd:input.companions.anchors.fd}})});}catch(error){try{policy?.close();}catch(cleanup){throwWithCleanup(error,[cleanup],'FACTS_POLICY_AND_CLOSE_FAILED');}throw error;}
 let closed=false;const issued=new WeakSet<object>();
 const guard=()=>{if(closed)unavailable('FACTS_CLOSED');stable();policy?.guard();};
 const identity=()=>{guard();const {contract,...data}=owner.experimentalIdentity();return Object.freeze(Object.assign(Object.create(null),data));};
 return Object.freeze({kind:'ORDINARY' as const,
  identity,storage(){guard();if(input.storageBinding!==undefined)return owner.storage(input.storageBinding);owner.source();return null;},
  positions(input:unknown){guard();return owner.experimentalPositions(input);},
  admittedCalls(input:unknown){guard();return owner.admittedCalls(input);},
  capacity(){guard();return owner.capacity();},dutySummary(){guard();return owner.dutySummary();},
  recordReads(input:unknown){guard();const original=owner.experimentalRecordReads(input,storageBinding);const batch=Object.freeze({scope:'OFFLINE_COMPLETED_PASS',pass:original.pass,rows:original.rows});issued.add(batch);return batch;},
  issued(batch:unknown){guard();owner.source();return typeof batch==='object'&&batch!==null&&issued.has(batch);},
  memory(){guard();const source=owner.source();return takeExperimentalOrdinaryReport({events:source.events,admissions:source.admissions,historyBytes:source.bytes});},
  memoryInputs(){guard();const source=owner.source();return Object.freeze({complete:false,mode:'ORDINARY',events:source.events,admissions:source.admissions,historyBytes:source.bytes});},
  close(){if(closed)return;closed=true;const errors:unknown[]=[];for(const fn of [()=>owner.close(),()=>policy?.close()])try{fn();}catch(error){errors.push(error);}if(errors.length)throwWithCleanup(errors[0],errors.slice(1),'FACTS_CLOSE_FAILED');},
 });
}
