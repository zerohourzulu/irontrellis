/** Private outer custody prototype over the exact sealed ordinary backend.
 * Uses retained anchored helpers. Not public HistoryFacts or an atomic
 * filesystem snapshot. No caller-supplied fd/text/log/absence/authority flag.
 */
import {closeSync,fstatSync} from 'node:fs';
import {types} from 'node:util';
import {basename,dirname,resolve} from 'node:path';
import {EngineError} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {record,time} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {openOrdinaryHeldReplay,finishOrdinaryMemoryReport,type OrdinaryHeldReplay,type OrdinaryMemoryReport} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {assertHistoryFactsMayOpen,enterOrdinaryReaderTenure} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {inspectMinimumPolicyPath,inspectMinimumPolicyMetadata,inspectMinimumPolicyReadFailure} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {throwWithCleanup} from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
import {openRoot,openChildFile,openPolicyParent,openPolicyFile,inspectStat,confirmFile,assertHeldDirectory,type HeldDirectory,type OpenedFile} from './anchored-walk.ts';
import {codeOf} from './data.ts';
import {captureRecordReadSelector} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {captureAdmittedCallsInput} from "@ramex-labs/irontrellis/internal-memory/gateway";

export type OrdinaryNamedReplay=Pick<OrdinaryHeldReplay,'source'|'judgment'|'witness'|'position'|'experimentalPositions'|'experimentalPositionsPage'|'operation'|'admittedCalls'|'capacity'|'close'>;
type Port={inner:OrdinaryHeldReplay;custody:()=>void;dispose:()=>unknown[];closed:boolean;closeComplete:boolean;closeFailed:boolean;closePrimary:unknown;depth:number;failed:boolean;primary:unknown};
const ports=new WeakMap<object,Port>();
const unavailable=(closed=false)=>new EngineError('READ_UNAVAILABLE',closed?'FACTS_CLOSED':'FACTS_UNAVAILABLE',{reason:closed?'FACTS_CLOSED':'FACTS_UNAVAILABLE'});
const fields=['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs']as const;
const changed=()=>new EngineError('HISTORY_CONFLICT','ordinary named companion or policy selection changed',{reason:'COMPANION_CHANGED_DURING_RUN'});
function get(owner:unknown):Port{if(owner===null||typeof owner!=='object')throw unavailable();const p=ports.get(owner);if(p===undefined)throw unavailable();return p;}
function stop(p:Port,error:unknown):never{if(!p.failed){p.failed=true;p.primary=error;}throw p.primary;}
function guard(p:Port):void{try{assertHistoryFactsMayOpen();p.custody();}catch(error){stop(p,error);}}
function run<T,I>(owner:unknown,capture:()=>I,operation:(inner:OrdinaryHeldReplay,input:I)=>T):T{
 const p=get(owner);if(p.closed)throw unavailable(true);if(p.failed)throw p.primary;
 if(p.depth!==0)return stop(p,new EngineError('READ_UNAVAILABLE','ordinary named query is not reentrant'));
 p.depth++;
 try{
  guard(p);
  // Match the backend's validation-before-query distinction. Invalid caller
  // arguments do not poison a valid owner; no error-code classification is used.
  let input:I;try{input=capture();}catch(error){guard(p);throw error;}
  let value:T;try{value=operation(p.inner,input);}catch(error){return stop(p,error);}
  guard(p);if(p.failed)throw p.primary;return value;
 }finally{
  p.depth--;
  if(p.failed&&p.depth===0){
   const errors=p.dispose();
   try{throwWithCleanup(p.primary,errors,'ORDINARY_NAMED_QUERY_AND_CLOSE_FAILED');}
   catch(error){p.primary=error;throw error;}
  }
 }
}
function capturePositions(input:unknown):readonly number[]{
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
  return capturePositions(indexed);
}

export function requireOrdinaryNamedReplay(owner:unknown):void{run(owner,()=>undefined,()=>undefined);}

/** PRIVATE experiment only. All ordinary owner methods still refuse after close.
 * Admit only successful COMPLETE outer cleanup, then delegate to the exact71
 * backend's private finalizer. This does not resolve the public memory contract.
 */
export function finishOrdinaryNamedMemoryReport(owner:unknown):OrdinaryMemoryReport{
 const p=get(owner);
 if(!p.closed)throw new EngineError('READ_UNAVAILABLE','ordinary named memory unavailable',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
 if(p.failed)throw p.primary;
 if(p.closeFailed)throw p.closePrimary;
 if(!p.closeComplete)throw new EngineError('READ_UNAVAILABLE','ordinary named close is incomplete',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
 return finishOrdinaryMemoryReport(p.inner);
}

export function openOrdinaryNamedReplay(historyPath:string,options:Readonly<{workParent:string}>):OrdinaryNamedReplay{
 assertHistoryFactsMayOpen(); // before even a named path/metadata open
 if(typeof historyPath!=='string')throw new EngineError('INVALID_INPUT');
 const captured=record(options,['workParent']);if(typeof captured.workParent!=='string')throw new EngineError('INVALID_INPUT');
 const leaveReader=enterOrdinaryReaderTenure();
 const path=resolve(historyPath),name=basename(path),files:OpenedFile[]=[],parents:HeldDirectory[]=[],absent:string[]=[];
 let root:HeldDirectory|undefined,inner:OrdinaryHeldReplay|undefined,disposed=false;
 const dispose=():unknown[]=>{
  if(disposed)return[];disposed=true;const errors:unknown[]=[];
  const ownedInner=inner;inner=undefined;try{ownedInner?.close();}catch(error){errors.push(error);}
  const closeOwned=(fd:number,dev:bigint,ino:bigint):void=>{
   try{const now=fstatSync(fd,{bigint:true});if(now.dev!==dev||now.ino!==ino)throw unavailable();closeSync(fd);}catch(error){errors.push(error);}
  };
  for(const file of files.splice(0))closeOwned(file.fd,file.stats.dev,file.stats.ino);
  for(const parent of parents.splice(0)){closeOwned(parent.fd,parent.dev,parent.ino);if(parent.chain.length>0&&parent.chain.every(x=>x.role==='ancestor'))for(const ancestor of parent.chain)closeOwned(ancestor.fd,ancestor.dev,ancestor.ino);}
  leaveReader();return errors;
 };
 try{
  root=openRoot(dirname(path));parents.push(root);
  const optional=(suffix:string):OpenedFile|undefined=>{
   const leaf=name+suffix;try{inspectStat(root!,leaf);}catch(error){if(codeOf(error)==='ENOENT'){absent.push(leaf);return undefined;}throw error;}
   const file=openChildFile(root!,leaf,Number.MAX_SAFE_INTEGER);files.push(file);return file;
  };
  const history=openChildFile(root,name,Number.MAX_SAFE_INTEGER);files.push(history);
  const pin=optional('.head'),anchor=optional('.anchors'),migrated=optional('.migrated'),witness=optional('.witness.json');
  const policyPath=inspectMinimumPolicyPath();let minimum:OpenedFile|undefined;
  if(policyPath!==undefined){
   try{const parent=openPolicyParent(policyPath);parents.push(parent);inspectMinimumPolicyMetadata(policyPath,inspectStat(parent,basename(policyPath)));minimum=openPolicyFile(parent,basename(policyPath));files.push(minimum);inspectMinimumPolicyMetadata(policyPath,minimum.stats);}
   catch(error){if(error instanceof EngineError)throw error;return inspectMinimumPolicyReadFailure(policyPath,error);}
  }
  const custody=():void=>{
   for(const file of files){const now=fstatSync(file.fd,{bigint:true});if(!fields.every(key=>now[key]===file.stats[key]))throw changed();confirmFile(file);}
   for(const leaf of absent){try{inspectStat(root!,leaf);}catch(error){if(codeOf(error)==='ENOENT')continue;throw error;}throw changed();}
   assertHeldDirectory(root!);if(inspectMinimumPolicyPath()!==policyPath)throw changed();
  };
  custody();assertHistoryFactsMayOpen();
  inner=openOrdinaryHeldReplay(history.fd,{label:path,...(anchor===undefined?{}:{anchors:{fd:anchor.fd}}),...(pin===undefined?{}:{pin:{fd:pin.fd}}),...(migrated===undefined?{}:{migrated:{fd:migrated.fd}}),...(witness===undefined?{}:{witness:{fd:witness.fd}}),...(minimum===undefined?{}:{minimumPolicy:{fd:minimum.fd,path:policyPath!}})});
  custody();assertHistoryFactsMayOpen();
  const facade:OrdinaryNamedReplay=Object.freeze({
   source(){return run(this,()=>undefined,x=>x.source());},judgment(){return run(this,()=>undefined,x=>x.judgment());},witness(){return run(this,()=>undefined,x=>x.witness());},
   position(input:unknown){return run(this,()=>time(input),(x,v)=>x.position(v));},
   experimentalPositions(input:unknown){return run(this,()=>capturePositions(input),(x,v)=>x.experimentalPositions(v));},experimentalPositionsPage(input:unknown){return run(this,()=>captureExperimentalPositionPage(input),(x,v)=>x.experimentalPositionsPage(v));},operation(input:unknown){return run(this,()=>captureRecordReadSelector(input),(x,v)=>x.operation(v));},admittedCalls(input:unknown){return run(this,()=>captureAdmittedCallsInput(input),(x,v)=>x.admittedCalls(v));},capacity(){return run(this,()=>undefined,x=>x.capacity());},
   close(){const p=get(this);if(p.closed)return;if(p.depth!==0)return stop(p,new EngineError('INVALID_INPUT','ordinary named close during active query'));p.closed=true;
    try{
     if(p.failed)throwWithCleanup(p.primary,p.dispose(),'ORDINARY_NAMED_FAILED_CLOSE');let failed=false,primary:unknown;
     try{p.custody();}catch(error){failed=true;primary=error;}const errors=p.dispose();if(failed)throwWithCleanup(primary,errors,'ORDINARY_CUSTODY_AND_CLOSE_FAILED');if(errors.length)throwWithCleanup(errors[0],errors.slice(1),'ORDINARY_NAMED_CLOSE_FAILED');
     p.closeComplete=true;
    }catch(error){p.closeFailed=true;p.closePrimary=error;throw error;}
   },
  });
  ports.set(facade,{inner,custody,dispose,closed:false,closeComplete:false,closeFailed:false,closePrimary:undefined,depth:0,failed:false,primary:undefined});return facade;
 }catch(error){throwWithCleanup(error,dispose(),'ORDINARY_NAMED_OPEN_AND_CLOSE_FAILED');}
}
