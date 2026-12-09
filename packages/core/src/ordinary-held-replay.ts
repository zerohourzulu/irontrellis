/** Private genuine read-only-format source owner. Not normative HistoryFacts or a public package export.
 * Portable file-record hashes and logical history hashes are intentionally distinct; no completion token/State input.
 * Caller retains the original fd and ALL close responsibility. Labels are messages only, never reopened paths.
 */
import{fstatSync,readSync}from 'node:fs';
import{createHash}from 'node:crypto';
import{types}from 'node:util';
import{EngineError}from './errors.ts';
import{scanHistory,CHUNK_LIMIT,type Identity}from './s1/foundation.ts';
import{lineFormatOf,readFirstLine,parseLine,loadBytes,parseInspectPin,pinProblemError,judgeInspectAnchorLogs,judgeInspectReplay}from './store.ts';
import{defaultReplayHooks}from './replay.ts';
import{entityRuntime}from './entity-runtime.ts';
import{captureData,time,record,identifier,contentHash}from './input.ts';
import{storageGenerationView}from './state.ts';
import{capacityOf}from './capacity.ts';
import{summarizeDutiesInReads}from './history-facts-duty-summary.ts';
import{captureRecordReadSelector,projectRecordReadFacts,type RecordReadFacts}from './record-read-facts.ts';
import{captureAdmittedCallsInput,admittedCallsFromRecords,type AdmittedCallsPage}from './admitted-call-pages.ts';
import{compareRecordKeys}from './state-records.ts';
import{openInspectWitnessReadSession,type WitnessSession}from './witness-session.ts';
import{parseInspectWitnessState,parseInspectWitnessReadSource,inspectMinimumPolicyPath,inspectMinimumPolicyMetadata,parseInspectMinimumPolicy,inspectMinimumPolicyReadFailure}from './witness-state.ts';
import{releaseStoreReader}from './store-runtime-ownership.ts';
import type{MutableReplayState}from './state.ts';
import type{ContentHash,HistoryHead,AuthorizationDomain,HistoryFormat}from './types.ts';
import{parseInspectAnchorLog}from './anchor.ts';
import type{AnchorTarget,InspectAnchorBacking,PinnedHeadStatus}from './anchor.ts';
export type OrdinaryHeldInputs=Readonly<{label:string;historyId?:ContentHash;witnessMode?:'OFFLINE'|false;companionBytes?:Readonly<Partial<Record<'pin'|'migrated'|'witness',Uint8Array>>>;pinText?:string;logs?:readonly AnchorTarget[];migratedText?:string;anchorBacking?:InspectAnchorBacking;anchors?:Readonly<{fd:number}>;pin?:Readonly<{fd:number}>;migrated?:Readonly<{fd:number}>;witness?:Readonly<{fd:number}>;minimumPolicy?:Readonly<{fd:number;path:string}>}>;
export type OrdinarySourceData=Readonly<{format:HistoryFormat;bytes:number;sha256:string;events:number;admissions:number;domain:AuthorizationDomain;
 portableGenesisRecordHash:ContentHash;portableHeadRecordHash:ContentHash;logicalGenesisHash:ContentHash;logicalHead:HistoryHead}>;
/** PROVISIONAL optionA/V1 only: not the accepted HistoryFactsIdentity or a normative schema amendment. */
export type ExperimentalOrdinaryIdentity=Readonly<{contract:'experimental-readonly-facts/1';format:HistoryFormat;versionSet:null;historyId:ContentHash;head:HistoryHead;events:number;admissions:number;domain:AuthorizationDomain;bytes:number;sha256:string;
 companions:Readonly<{anchors?:Readonly<{bytes:number;sha256:string}>;pin?:Readonly<{bytes:number;sha256:string}>;witness?:Readonly<{bytes:number;sha256:string}>;migrated?:Readonly<{bytes:number;sha256:string}>}>;pinnedHeadStatus:PinnedHeadStatus;remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED';loadedBy:'FULL_REPLAY'}>;
export type ExperimentalOrdinaryBatch=Readonly<{scope:'EXPERIMENTAL_OFFLINE_COMPLETED_PASS';contract:'experimental-readonly-facts/1';pass:Readonly<{historyId:ContentHash;head:HistoryHead;bytes:number;sha256:string;batch:number}>;rows:readonly Readonly<{selector:ReturnType<typeof captureRecordReadSelector>;operation:RecordReadFacts}>[]}>;
export type OrdinaryMemoryReport=Readonly<{version:'irontrellis-memory/1';mode:'ORDINARY';events:number;admissions:number;historyBytes:number;maxRss:number}>;
export interface OrdinaryHeldReplay{
 source():OrdinarySourceData;
 judgment():Readonly<{chain:'OK';pinnedHeadStatus:PinnedHeadStatus;rollback:false}>;
 witness():Readonly<{remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED'}>;
 experimentalIdentity():ExperimentalOrdinaryIdentity;
 experimentalRecordReads(selectors:unknown,binding?:unknown):ExperimentalOrdinaryBatch;
 storage(binding:unknown):ReturnType<typeof storageGenerationView>;
 experimentalIssued(batch:unknown):boolean;
 experimentalPosition(position:unknown):Readonly<{position:number;hash:ContentHash|null}>;
 experimentalPositions(positions:unknown):readonly Readonly<{position:number;hash:ContentHash|null}>[];
 experimentalPositionsPage(positions:unknown):readonly Readonly<{position:number;hash:ContentHash|null}>[];
 position(position:unknown):Readonly<{position:number;portableRecordHash:ContentHash|null;logicalHistoryHash:ContentHash|null}>;
 operation(selector:unknown):RecordReadFacts;
 admittedCalls(input:unknown):AdmittedCallsPage;
 capacity():ReturnType<typeof capacityOf>;
 dutySummary():ReturnType<typeof summarizeDutiesInReads>;
 close():void;
}
type Held=Readonly<{fd:number;identity:Identity;name?:'pin'|'witness'|'migrated'|'anchors'}>;
const RAW_COMPANIONS=new WeakMap<Held,Readonly<{bytes:number;sha256:string}>>();
type ReadSession=Pick<WitnessSession,'opened'|'guardRead'|'close'>;
type Port={providedIdentities:Readonly<Record<string,Readonly<{bytes:number;sha256:string}>>>;closeFailed:boolean;closePrimary:unknown;memoryFailed:boolean;memoryPrimary:unknown;unprovenCompanions:boolean;experimentalBatches:WeakSet<object>;experimentalBatch:number;held:readonly Held[];policyPath:string|undefined;session:ReadSession|undefined;witness:Readonly<{remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED'}>;fd:number;identity:Identity;state:MutableReplayState|undefined;hashes:ContentHash[];source:OrdinarySourceData;judgment:ReturnType<typeof judgeInspectReplay>;closed:boolean;depth:number;failed:boolean;primary:unknown};
function captureOrdinaryStorageBinding(input:unknown){
 const value=record(input,['slot'],['id']);
 return Object.freeze({slot:identifier(value.slot),id:Object.hasOwn(value,'id')?contentHash(value.id):undefined});
}
const PORTS=new WeakMap<object,Port>();
const fields=['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs']as const;
const unavailable=(closed:boolean)=>new EngineError('READ_UNAVAILABLE',closed?'FACTS_CLOSED':'FACTS_UNAVAILABLE',{reason:closed?'FACTS_CLOSED':'FACTS_UNAVAILABLE'});
const changed=()=>new EngineError('HISTORY_CONFLICT','history changed during ordinary held replay',{reason:'CHANGED_DURING_RUN'});
function stat(fd:number):Identity{const s=fstatSync(fd,{bigint:true});if(!s.isFile()||s.size<0n||s.size>BigInt(Number.MAX_SAFE_INTEGER))throw unavailable(false);return Object.freeze(Object.fromEntries(fields.map(k=>[k,s[k]])))as Identity;}
function stable(p:Pick<Port,'fd'|'identity'>):void{const now=stat(p.fd);if(!fields.every(k=>p.identity[k]===now[k]))throw changed();}
function companionChanged():EngineError{return new EngineError('HISTORY_CONFLICT','companion changed during ordinary held replay',{reason:'COMPANION_CHANGED_DURING_RUN'});}
function heldStable(h:Held):void{const now=stat(h.fd);if(!fields.every(k=>h.identity[k]===now[k]))throw companionChanged();}
/** Snapshot THIS borrowed descriptor with positional reads; no path open, fd close or caller-offset change. */
function heldText(h:Held):string{heldStable(h);const b=Buffer.allocUnsafe(Number(h.identity.size));let at=0;while(at<b.length){const length=Math.min(CHUNK_LIMIT,b.length-at),n=readSync(h.fd,b,at,length,at);if(!Number.isSafeInteger(n)||n<=0||n>length)throw companionChanged();at+=n;}if(readSync(h.fd,Buffer.allocUnsafe(1),0,1,b.length)!==0)throw companionChanged();heldStable(h);RAW_COMPANIONS.set(h,Object.freeze({bytes:b.length,sha256:createHash('sha256').update(b).digest('hex')}));return b.toString('utf8');}
function sourcesStable(p:Port):void{stable(p);for(const h of p.held)heldStable(h);if(inspectMinimumPolicyPath()!==p.policyPath)throw companionChanged();}
function notChecked(error:unknown):boolean{return error instanceof EngineError&&error.code==='WITNESS_UNAVAILABLE'&&(error.detail as {reason?:unknown}|undefined)?.reason==='NOT_CHECKED';}
function guardWitness(p:Port,state:MutableReplayState):void{try{p.session?.guardRead(state);}catch(error){if(!(p.witness.remoteWitnessCheck==='SKIPPED'&&notChecked(error)))throw error;}}
function port(owner:unknown):Port{if(owner===null||typeof owner!=='object')throw unavailable(false);const p=PORTS.get(owner);if(p===undefined)throw unavailable(false);return p;}
function live(owner:unknown):Port{const p=port(owner);if(p.closed)throw unavailable(true);if(p.failed)throw p.primary;return p;}
function fail(p:Port,error:unknown):never{if(!p.failed){p.failed=true;p.primary=error;}throw p.primary;}
function query<T>(owner:unknown,operation:(p:Port,state:MutableReplayState)=>T):T{const p=live(owner);if(p.depth!==0)return fail(p,unavailable(false));p.depth++;try{sourcesStable(p);guardWitness(p,p.state!);const result=operation(p,p.state!);sourcesStable(p);if(p.failed)throw p.primary;return result;}catch(error){return fail(p,error);}finally{p.depth--;}}
/** Versioned experiment: never synthesize bytes from strings or rewrite the shared compact mapper. */
function experimentalIdentity(p:Port):ExperimentalOrdinaryIdentity{
 if(p.unprovenCompanions)throw new EngineError('READ_UNAVAILABLE','experimental identity needs exact supplied companion byte provenance',{reason:'PROJECTION_UNSUPPORTED',field:'experimentalCompanionBytes'});
 const companions:Record<string,Readonly<{bytes:number;sha256:string}>>=Object.assign(Object.create(null),p.providedIdentities);
 for(const h of p.held)if(h.name!==undefined){const raw=RAW_COMPANIONS.get(h);if(raw===undefined)throw new EngineError('READ_UNAVAILABLE','experimental identity has no judged bytes for supplied companion',{reason:'PROJECTION_UNSUPPORTED',field:'experimentalCompanionBytes'});Object.defineProperty(companions,h.name,{value:raw,enumerable:true});}
 const data=captureData({contract:'experimental-readonly-facts/1',format:p.source.format,versionSet:null,historyId:p.source.logicalGenesisHash,head:p.source.logicalHead,events:p.source.events,admissions:p.source.admissions,domain:p.source.domain,bytes:p.source.bytes,sha256:p.source.sha256,companions,pinnedHeadStatus:p.judgment.pinnedHeadStatus,remoteWitnessCheck:p.witness.remoteWitnessCheck,loadedBy:'FULL_REPLAY'})as ExperimentalOrdinaryIdentity;
 return Object.freeze(Object.assign(Object.create(null),data,{companions:Object.freeze(Object.assign(Object.create(null),data.companions))}));
}
function selectors(input:unknown):readonly ReturnType<typeof captureRecordReadSelector>[] {
 if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype||input.length<1||input.length>64||Reflect.ownKeys(input).length!==input.length+1)throw new EngineError('INVALID_INPUT','experimental recordReads takes1..64 own selectors');
 const out:ReturnType<typeof captureRecordReadSelector>[]=[];for(let i=0;i<input.length;i++){const d=Object.getOwnPropertyDescriptor(input,String(i));if(d===undefined||!Object.hasOwn(d,'value')||!d.enumerable)throw new EngineError('INVALID_INPUT');Object.defineProperty(out,String(i),{value:captureRecordReadSelector(d.value),enumerable:true});}return Object.freeze(out);
}
/** Preserve all requested occurrences; only the DISTINCT U53 positions are capped. */
function positionList(input:unknown):readonly number[]{
 if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype||Reflect.ownKeys(input).length!==input.length+1)throw new EngineError('INVALID_INPUT','positions takes an own dense unsigned list');
 const values:number[]=[],distinct=new Set<number>();for(let i=0;i<input.length;i++){const d=Object.getOwnPropertyDescriptor(input,String(i));if(d===undefined||!Object.hasOwn(d,'value')||!d.enumerable)throw new EngineError('INVALID_INPUT');const n=d.value;if(typeof n!=='number'||!Number.isSafeInteger(n)||n<0||Object.is(n,-0))throw new EngineError('INVALID_INPUT');distinct.add(n);if(distinct.size>4096)throw new EngineError('INVALID_INPUT','positions takes at most4096 distinct positions');Object.defineProperty(values,String(i),{value:n,enumerable:true});}return Object.freeze(values);
}
/** Explicit opt-in page proposal v2: 0..64 TOTAL indexed occurrences.
 * Only own length and numeric data slots are input; non-index own extras/symbols are ignored unread.
 * Never enumerate caller keys. Reuse strict scalar capture on a fresh <=64-slot array.
 * Original experimentalPositions() and its exact closed-array/distinct-value contract remain unchanged.
 */
function captureExperimentalPositionPage(input:unknown):readonly number[]{
  if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype)throw new EngineError('INVALID_INPUT','experimentalPositionsPage takes an own dense list of at most 64 occurrences');
  const length=Object.getOwnPropertyDescriptor(input,'length');
  if(length===undefined||!Object.hasOwn(length,'value')||!Number.isSafeInteger(length.value)||length.value<0||length.value>64)throw new EngineError('INVALID_INPUT','experimentalPositionsPage takes at most 64 total occurrences');
  const indexed:number[]=[];
  for(let at=0;at<length.value;at++){
    const descriptor=Object.getOwnPropertyDescriptor(input,String(at));
    if(descriptor===undefined||!Object.hasOwn(descriptor,'value')||descriptor.enumerable!==true)throw new EngineError('INVALID_INPUT','experimentalPositionsPage takes own enumerable numeric data slots');
    Object.defineProperty(indexed,String(at),{value:descriptor.value,enumerable:true});
  }
  return positionList(indexed);
}

const unsupportedMemory=()=>new EngineError('READ_UNAVAILABLE','ordinary memory report unavailable',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
/** PRIVATE EXPERIMENT, not facts.memory(): §5 closes every owner method, while §11.9 samples AFTER close.
 * Only scalar counts of the actual factory pass survive; no caller counts/State/fd or ledger/native denominator.
 */
export function finishOrdinaryMemoryReport(owner:unknown):OrdinaryMemoryReport{
 const p=port(owner);if(!p.closed)throw unsupportedMemory();if(p.failed)throw p.primary;if(p.closeFailed)throw p.closePrimary;if(p.memoryFailed)throw p.memoryPrimary;
 try{
  const values={events:p.source.events,admissions:p.source.admissions,historyBytes:p.source.bytes};for(const n of Object.values(values))if(!Number.isSafeInteger(n)||n<0||Object.is(n,-0))throw unsupportedMemory();
  // Read the runtime diagnostic only here, after successful owner close, immediately before result capture.
  const descriptor=Object.getOwnPropertyDescriptor(process.resourceUsage(),'maxRSS');if(descriptor===undefined||!Object.hasOwn(descriptor,'value'))throw unsupportedMemory();const kb=descriptor.value;
  if(typeof kb!=='number'||!Number.isSafeInteger(kb)||kb<0||Object.is(kb,-0))throw unsupportedMemory();const maxRss=kb*1024;if(!Number.isSafeInteger(maxRss))throw unsupportedMemory();
  return captureData({version:'irontrellis-memory/1',mode:'ORDINARY',...values,maxRss},4096,64,2)as OrdinaryMemoryReport;
 }catch(error){p.memoryFailed=true;p.memoryPrimary=error;throw error;}
}
/** Factory provenance only; neither a structural copy nor a string flag admits a source owner. */
export function requireOrdinaryHeldReplay(owner:unknown):void{query(owner,()=>undefined);}
function createOwner(fd:number,identity:Identity,state:MutableReplayState,hashes:ContentHash[],source:OrdinarySourceData,judgment:ReturnType<typeof judgeInspectReplay>,session:ReadSession|undefined,held:readonly Held[],policyPath:string|undefined,witness:Readonly<{remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED'}>,unprovenCompanions:boolean,providedIdentities:Port['providedIdentities']={}):OrdinaryHeldReplay{
 const p:Port={providedIdentities,fd,identity,state,hashes,source,judgment,session,held,policyPath,witness,closeFailed:false,closePrimary:undefined,memoryFailed:false,memoryPrimary:undefined,unprovenCompanions,experimentalBatches:new WeakSet(),experimentalBatch:0,closed:false,depth:0,failed:false,primary:undefined};
 const owner:OrdinaryHeldReplay=Object.freeze({
  source(){return query(this,p=>p.source);},judgment(){return query(this,p=>p.judgment);},witness(){return query(this,p=>p.witness);},
  experimentalIdentity(){return query(this,p=>experimentalIdentity(p));},
  experimentalPosition(input:unknown){live(this);const at=time(input);return query(this,(_p,s)=>Object.freeze({position:at,hash:s.eventHistoryHashes[at]??null}));},
  experimentalPositions(input:unknown){live(this);const captured=positionList(input);return query(this,(_p,s)=>Object.freeze(captured.map(at=>{const hash=at>=s.events.length?null:s.eventHistoryHashes[at];if(hash===undefined)throw unavailable(false);return Object.freeze({position:at,hash});})));},
  experimentalPositionsPage(input:unknown){live(this);return this.experimentalPositions(captureExperimentalPositionPage(input));},
  experimentalRecordReads(input:unknown,bindingInput?:unknown){const p=live(this),captured=selectors(input),binding=bindingInput===undefined?undefined:captureOrdinaryStorageBinding(bindingInput);const batch=query(this,(p,s)=>{
   const identity=experimentalIdentity(p),number=p.experimentalBatch+1;if(!Number.isSafeInteger(number))throw unavailable(false);
   const rows=Object.freeze(captured.map(selector=>{const operation=projectRecordReadFacts(s,identity.historyId,binding,selector);try{return captureData({selector,operation},65536,4096,16);}catch{throw unavailable(false);}}));
   return captureData({scope:'EXPERIMENTAL_OFFLINE_COMPLETED_PASS',contract:'experimental-readonly-facts/1',pass:{historyId:identity.historyId,head:identity.head,bytes:identity.bytes,sha256:identity.sha256,batch:number},rows},8*1024*1024,64*8192,20)as ExperimentalOrdinaryBatch;
  });p.experimentalBatch=batch.pass.batch;p.experimentalBatches.add(batch);return batch;},
  experimentalIssued(batch:unknown){return query(this,p=>batch!==null&&typeof batch==='object'&&p.experimentalBatches.has(batch));},
  position(input:unknown){live(this);const at=time(input);return query(this,(p,s)=>Object.freeze({position:at,portableRecordHash:p.hashes[at]??null,logicalHistoryHash:s.eventHistoryHashes[at]??null}));},
  operation(input:unknown){live(this);const selector=captureRecordReadSelector(input);return query(this,(p,s)=>projectRecordReadFacts(s,p.source.logicalGenesisHash,undefined,selector));},
  admittedCalls(input:unknown){live(this);const captured=captureAdmittedCallsInput(input);return query(this,(_p,s)=>{
   // Ordinary backing intentionally already holds the population. This is not a paged-State or memory-bound claim.
   const keys=[...s.intentAdmissions.keys()].sort(compareRecordKeys);
   const records={*intentRecordsAfter(after:string|null){for(const key of keys){if(after!==null&&compareRecordKeys(key,after)<=0)continue;const a=s.intentAdmissions.get(key),d=s.intentDeclarations.get(key)?.data;
    if(a===undefined||d===undefined||d===null||typeof d!=='object')throw unavailable(false);
    yield{key,record:Object.freeze({intentId:key,admissionPosition:a.admissionEventPosition,termsCommitment:Object.hasOwn(d,'termsCommitment')?(d as Record<string,unknown>).termsCommitment:null})};}}};
   return admittedCallsFromRecords(records,captured,s.events.length);
  });},
  storage(input:unknown){live(this);const binding=captureOrdinaryStorageBinding(input);return query(this,(_p,s)=>storageGenerationView(s,binding));},
  dutySummary(){return query(this,(_p,s)=>summarizeDutiesInReads(s,fn=>fn()));},
  capacity(){return query(this,(_p,s)=>captureData(capacityOf(s),65536,4096,16)as ReturnType<typeof capacityOf>);},
  close(){const p=port(this);if(p.closed)return;if(p.depth!==0)return fail(p,new EngineError('INVALID_INPUT','ordinary owner close during active query'));p.closed=true;const session=p.session;p.session=undefined;try{session?.close();}catch(error){p.closeFailed=true;p.closePrimary=error;throw error;}finally{p.state=undefined;p.hashes=[];}},
 });PORTS.set(owner,p);return owner;
}
/** Fully replay actual bytes of THIS borrowed held fd, using the original loader/default validators and judge.
 * Companions are private caller-supplied held data/ports. The fixed offline witness host never submits or writes.
 * No public raw State, iterator, custom hooks, resume image, source hash token or mutable-tail operation is accepted.
 */
export function openOrdinaryHeldReplay(fd:number,inputs:OrdinaryHeldInputs):OrdinaryHeldReplay{
 const scan=scanHistory(fd,{lineFormatOf,readFirstLine,parseLine,onLine(){throw new EngineError('INVALID_INPUT','ordinary held owner only accepts read-only history formats');}});
 if(scan.disposition!=='EMPTY'&&scan.disposition!=='ORDINARY')throw new EngineError('INVALID_INPUT','ordinary held owner only accepts read-only history formats');
 const before=scan.identity;stable({fd,identity:before});
 if(inputs.pin!==undefined&&inputs.pinText!==undefined||inputs.migrated!==undefined&&inputs.migratedText!==undefined)throw new EngineError('INVALID_INPUT','duplicate held/text companion inputs');
 const providedIdentities:Record<string,Readonly<{bytes:number;sha256:string}>>=Object.create(null);
 const suppliedTexts:Partial<Record<'pin'|'migrated'|'witness',string>>={};
 for(const name of ['pin','migrated','witness']as const){const value=inputs.companionBytes?.[name];if(value===undefined)continue;
  if(types.isProxy(value)||!types.isUint8Array(value))throw new EngineError('INVALID_INPUT');
  if(inputs[name]!==undefined||(name==='pin'&&inputs.pinText!==undefined)||(name==='migrated'&&inputs.migratedText!==undefined))throw new EngineError('INVALID_INPUT','duplicate byte/descriptor/text companion');
  const size=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'length')!.get!.call(value);
  if(size>(name==='witness'?1048576:131072))throw new EngineError('INVALID_INPUT');
  const copy=new Uint8Array(size);Uint8Array.prototype.set.call(copy,value);
  suppliedTexts[name]=Buffer.from(copy).toString('utf8');providedIdentities[name]=Object.freeze({bytes:size,sha256:createHash('sha256').update(copy).digest('hex')});
 }
 const held:Held[]=[];
 const pinHeld=inputs.pin===undefined?undefined:Object.freeze({fd:inputs.pin.fd,identity:stat(inputs.pin.fd),name:'pin' as const});if(pinHeld!==undefined)held.push(pinHeld);
 const pinText=pinHeld===undefined?suppliedTexts.pin??inputs.pinText:heldText(pinHeld);
 let pin:ReturnType<typeof parseInspectPin>,malformed:EngineError|undefined;
 try{pin=parseInspectPin(pinText,inputs.label+'.head');}catch(error){if(!(error instanceof EngineError&&error.code==='ROLLBACK_DETECTED'))throw error;malformed=error;}
 if (scan.disposition === 'EMPTY') {
  stable({fd, identity: before});
  if (malformed !== undefined) throw malformed;
  if (pin !== undefined) throw pinProblemError('ROLLBACK', inputs.label, inputs.label + '.head', pin, undefined, undefined);
 }
 if(inputs.anchors!==undefined&&((inputs.logs?.length??0)>0||inputs.anchorBacking!==undefined))throw new EngineError('INVALID_INPUT','held anchors cannot be combined with caller log/backing ports');
 const anchorsHeld=inputs.anchors===undefined?undefined:Object.freeze({fd:inputs.anchors.fd,identity:stat(inputs.anchors.fd),name:'anchors' as const});
 // Existing Gateway raw-anchor input allowance, not a universal Core grammar or ordinary-memory bound.
 if(anchorsHeld!==undefined){if(anchorsHeld.identity.size>64n*1024n*1024n)throw new EngineError('READ_UNAVAILABLE','held raw anchors exceed64MiB port allowance',{reason:'PROJECTION_UNSUPPORTED',field:'anchorsBytes'});held.push(anchorsHeld);}
 const heldAnchorLog:AnchorTarget|undefined=anchorsHeld===undefined?undefined:Object.freeze({kind:'local',name:'local-head-file',location:inputs.label+'.anchors',async submit(){throw unavailable(false);},entries(){return parseInspectAnchorLog(heldText(anchorsHeld),inputs.label+'.anchors');}});
 const logs = heldAnchorLog === undefined ? inputs.logs ?? [] : [heldAnchorLog];
 if (scan.disposition === 'EMPTY') {
  judgeInspectAnchorLogs(inputs.label, undefined, logs, inputs.anchorBacking);
  stable({fd, identity: before});
  throw new EngineError('HISTORY_EMPTY', `history ${inputs.label} has no events`);
 }
 const migratedHeld=inputs.migrated===undefined?undefined:Object.freeze({fd:inputs.migrated.fd,identity:stat(inputs.migrated.fd),name:'migrated' as const});if(migratedHeld!==undefined)held.push(migratedHeld);
 const bytes=Buffer.allocUnsafe(scan.size);let at=0;
 while(at<bytes.length){const n=readSync(fd,bytes,at,Math.min(CHUNK_LIMIT,bytes.length-at),at);if(!Number.isSafeInteger(n)||n<=0||n>bytes.length-at)throw changed();at+=n;}
 if(readSync(fd,Buffer.allocUnsafe(1),0,1,bytes.length)!==0)throw changed();stable({fd,identity:before});
 const loaded=loadBytes(bytes,defaultReplayHooks);if(loaded.error!==undefined)throw loaded.error;
 const state=loaded.state;if(state===undefined)throw new EngineError('HISTORY_EMPTY',`history ${inputs.label} has no events`);
 if(state.format!==scan.format||entityRuntime(state)!==undefined||loaded.recordHashes.length!==state.events.length)throw unavailable(false);
 const digest=createHash('sha256').update(bytes).digest('hex');if(loaded.digest?.copy().digest('hex')!==digest||loaded.size!==bytes.length)throw changed();
 const observed=loaded.recordHashes[0];
 if(inputs.historyId!==undefined&&observed!==inputs.historyId)throw new EngineError('HISTORY_IDENTITY_MISMATCH','the configured history id does not match',{expected:inputs.historyId,observed});
 const judgment=judgeInspectReplay(inputs.label,state,p=>loaded.recordHashes[p],pin,malformed,logs,migratedHeld===undefined?suppliedTexts.migrated??inputs.migratedText:heldText(migratedHeld),inputs.anchorBacking);
 stable({fd,identity:before});
 const source=captureData({format:state.format,bytes:bytes.length,sha256:digest,events:state.events.length,admissions:state.intentAdmissions.size,domain:state.genesis.domain,
  portableGenesisRecordHash:loaded.recordHashes[0],portableHeadRecordHash:loaded.recordHashes.at(-1),logicalGenesisHash:state.eventHistoryHashes[0],logicalHead:state.head})as OrdinarySourceData;
 // Minimum selection is taken from the real process environment, not a caller-disable flag.
 const policyPath=inspectMinimumPolicyPath();
 const witnessHeld=inputs.witness===undefined?undefined:Object.freeze({fd:inputs.witness.fd,identity:stat(inputs.witness.fd),name:'witness' as const});
 if(witnessHeld!==undefined)held.push(witnessHeld);
 let minimumHeld:Held|undefined;
 let session:ReadSession|undefined,adopted=false;
 return releaseStoreReader(()=>{
  if(inputs.witnessMode!==false)session=openInspectWitnessReadSession(Object.freeze({path:inputs.label,inspect:true,validateLikeWriter:true,
   state:()=>{stable({fd,identity:before});return state;},signer:()=>undefined,
   async locked(){throw unavailable(false);},async completePending(){throw unavailable(false);},
   readWitnessState:()=>parseInspectWitnessState(witnessHeld===undefined?suppliedTexts.witness:heldText(witnessHeld),inputs.label+'.witness.json'),
   readInspectWitnessSource:()=>parseInspectWitnessReadSource(witnessHeld===undefined?suppliedTexts.witness:heldText(witnessHeld),inputs.label+'.witness.json'),
   readMinimumPolicy:()=>{
    if(policyPath===undefined){if(inputs.minimumPolicy!==undefined)throw new EngineError('INVALID_INPUT','unselected minimum policy descriptor');return undefined;}
    if(inputs.minimumPolicy===undefined||inputs.minimumPolicy.path!==policyPath)return inspectMinimumPolicyReadFailure(policyPath,new Error('matching held minimum policy descriptor required'));
    try{inspectMinimumPolicyMetadata(policyPath,fstatSync(inputs.minimumPolicy.fd,{bigint:true}));minimumHeld=Object.freeze({fd:inputs.minimumPolicy.fd,identity:stat(inputs.minimumPolicy.fd)});held.push(minimumHeld);return parseInspectMinimumPolicy(heldText(minimumHeld),policyPath);}
    catch(error){if(error instanceof EngineError)throw error;return inspectMinimumPolicyReadFailure(policyPath,error);}
   },
  }));
  session?.opened();let remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED'='NOT_REQUIRED';
  try{session?.guardRead(state);}catch(error){if(!notChecked(error))throw error;remoteWitnessCheck='SKIPPED';}
  stable({fd,identity:before});for(const h of held)heldStable(h);if(inspectMinimumPolicyPath()!==policyPath)throw companionChanged();
  const owner=createOwner(fd,before,state,loaded.recordHashes,source,judgment,session,held,policyPath,Object.freeze({remoteWitnessCheck}),inputs.pinText!==undefined||inputs.migratedText!==undefined||(inputs.logs?.length??0)>0||inputs.anchorBacking!==undefined,providedIdentities);adopted=true;return owner;
 },()=>{if(!adopted)session?.close();});
}
