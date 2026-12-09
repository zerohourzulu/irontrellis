/** Gateway acquisition boundary for the common Core owner. No State escapes. */
import {closeSync} from 'node:fs';
import {basename,dirname,resolve} from 'node:path';
import {openHeldHistoryFacts} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {OwnerMemoryLedger,dedicatedBuffer} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {EngineError} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {inspectMinimumPolicyPath,inspectMinimumPolicyMetadata,parseInspectMinimumPolicy,inspectMinimumPolicyReadFailure} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {openRoot,openChildFile,inspectStat,heldChunks,confirmFile,assertHeldDirectory,closeHeldChecked,openPolicyParent,openPolicyFile,readHeldUtf8,type HeldDirectory,type OpenedFile} from './anchored-walk.ts';
import {borrowCommandBuffers,borrowCommandText,connectCommandBuffers} from './command-buffer-accounting.ts';
import {captureOfflineStorageBindingOption} from './offline-storage-binding.ts';
import type {InspectFactsOptions} from './inspect-history-facts.ts';
import {codeOf,GatewayError,historySizeError} from './data.ts';
import {throwWithCleanup} from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
const changed=():never=>{throw new EngineError('HISTORY_CONFLICT','history companion changed during run',{reason:'CHANGED_DURING_RUN'});};
/** Only the format-specific cap check sets these counts. Other replay errors keep their precedence. */
export function rethrowHistoryReadError(error: unknown): never {
  if (error instanceof EngineError && Object.hasOwn(error, 'historySize') && error.historySize) {
    throw historySizeError(error.historySize.bytes, error.historySize.limit);
  }
  throw error;
}
export function openGatewayFactsPolicy(){
 const path=inspectMinimumPolicyPath();let parent:HeldDirectory|undefined,file:OpenedFile|undefined,closed=false;
 const guard=()=>{if(closed)throw new EngineError('READ_UNAVAILABLE','FACTS_CLOSED',{reason:'FACTS_CLOSED'});if(inspectMinimumPolicyPath()!==path)changed();if(file)confirmFile(file);if(parent)assertHeldDirectory(parent);};
 const close=()=>{if(closed)return;closed=true;const errors:unknown[]=[];try{if(file)closeSync(file.fd);}catch(e){errors.push(e);}try{if(parent)closeHeldChecked(parent);}catch(e){errors.push(e);}if(errors.length)throwWithCleanup(errors[0],errors.slice(1),'POLICY_CLOSE_FAILED');};
 try{
  if(path===undefined)return Object.freeze({descriptor:undefined,document:undefined,guard,close});
  parent=openPolicyParent(path);file=openPolicyFile(parent,basename(path));inspectMinimumPolicyMetadata(path,file.stats);
  const text=readHeldUtf8(file),release=borrowCommandText(text);
  let document:ReturnType<typeof parseInspectMinimumPolicy>;try{document=parseInspectMinimumPolicy(text,path);}finally{release();}
  guard();return Object.freeze({descriptor:Object.freeze({fd:file.fd,path}),document,guard,close});
 }catch(error){try{close();}catch(cleanup){throwWithCleanup(error,[cleanup],'POLICY_AND_CLOSE_FAILED');}if(error instanceof EngineError)throw error;if(path!==undefined)return inspectMinimumPolicyReadFailure(path,error);throw error;}
}
/** 3A-R07 (RULINGS-07 blind 6; PSEUDOCODE-06 common custody): the acquisition's cleanup duty is held from acquisition
 * until its wrapper exists. A failure in that gap poisons the acquisition's ledger, closes the acquisition once and stays
 * primary (a thrown undefined included), with the close errors attached in order. */
export function holdUntilWrapped<A extends Readonly<{ledger:Readonly<{poison():void}>;close():void}>,T>(acquired:A,wrap:(acquired:A)=>T):T{
 try{return wrap(acquired);}
 catch(error){const cleanup:unknown[]=[];try{acquired.ledger.poison();}catch(e){cleanup.push(e);}try{acquired.close();}catch(e){cleanup.push(e);}return throwWithCleanup(error,cleanup,'FACTS_AND_CLOSE_FAILED');}
}
/** The publication gate's reading of the shared ledger's close record: snapshot, full verify and inspect publish their
 * result only after the history owner's ledger has closed without failing. A FAILED record (an owner failure, a work file
 * still registered at close, or a failed close step, a deferred pool teardown included) refuses the result even when no
 * error reached the command. An owner on the format-2 route (eligible) must also have closed SEALED: its private work
 * files all passed their checks; anything less refuses (WORK_FILE_MISMATCH). Read once the facts owner has closed
 * everything (its terminal close): like the end check, on a command that already failed it is attached to that
 * command's own error, which stays primary. */
export function requirePublishableOwner(ledger:Readonly<{closeOutcome():Readonly<{disposition:string}>;sealOutcome():Readonly<{eligible:boolean;seal:string}>}>):void{
 if(ledger.closeOutcome().disposition==='FAILED')throw new EngineError('READ_UNAVAILABLE','the history owner failed during this command, so its result is not published. Run the command again; if it fails the same way, keep the history and report the failure.',{reason:'OWNER_FAILED'});
 const seal=ledger.sealOutcome();if(!seal.eligible||seal.seal==='SEALED')return;
 throw new EngineError('READ_UNAVAILABLE','the history owner could not confirm that its private work files were unchanged, so its result is not published. Run the command again; if it fails the same way, keep the history and report the failure.',{reason:'WORK_FILE_MISMATCH'});
}
/** D12 (RULINGS-05 item 5): the three commands keep at most 16 MiB of record bodies in memory (Core's own default stays
 * 64 MiB). MEASURE-04: about -43 MiB peak on snapshot at 100MiB, no measured speed cost; an explicit option still wins. */
export const THREE_COMMAND_BODY_BUDGET_BYTES=16*1024*1024;
export function openGatewayCoreFacts(historyPath:string,options:InspectFactsOptions,offline:boolean,borrowedParent?:HeldDirectory,borrowedHistory?:OpenedFile,borrowedCompanions?:ReadonlyMap<string,OpenedFile>){
 const path=resolve(historyPath),name=basename(path),storageBinding=captureOfflineStorageBindingOption(options);
 if(borrowedParent){assertHeldDirectory(borrowedParent);if(resolve(borrowedParent.path)!==dirname(path))throw new EngineError('INVALID_INPUT','held history parent does not match history path');}
 if(borrowedHistory&&(!borrowedParent||borrowedHistory.parent!==borrowedParent||borrowedHistory.name!==name))throw new EngineError('INVALID_INPUT','borrowed history must belong to the held history parent');
 // 3A-R04: the three commands (snapshot, full verify, inspect) own this ledger; only here is the private stage-3A option set.
 const parent=borrowedParent??openRoot(dirname(path)),ledger=new OwnerMemoryLedger({stage3A:true});
 const companionFiles=new Map<string,OpenedFile>();
 const files:OpenedFile[]=[],borrowedFiles:OpenedFile[]=[],absent:string[]=[],releases:Array<()=>void>=[];
 let facts:ReturnType<typeof openHeldHistoryFacts>|undefined,closed=false,disconnect=()=>{};
 // 3A-R07 (RULINGS-07 blind 6): each release is drained in its own try, in today's order (last borrowed first), so one
 // failing release never strands the rest; the errors are returned in order.
 const releaseBytes=():unknown[]=>{const errors:unknown[]=[];while(releases.length){const release=releases.pop()!;try{release();}catch(error){errors.push(error);}}return errors;};
 const stable=()=>{if(borrowedHistory)confirmFile(borrowedHistory);for(const file of [...files,...borrowedFiles])confirmFile(file);for(const leaf of absent){try{inspectStat(parent,leaf);}catch(e){if(codeOf(e)==='ENOENT')continue;throw e;}changed();}assertHeldDirectory(parent);};
 const cleanup=()=>{const errors:unknown[]=[];const attempt=(fn:()=>void)=>{try{fn();}catch(e){errors.push(e);}};attempt(()=>facts?.close());errors.push(...releaseBytes());for(const fn of [()=>disconnect(),...files.map(file=>()=>closeSync(file.fd)),()=>{if(!borrowedParent)closeHeldChecked(parent);},()=>{if(errors.length!==0)ledger.poison();ledger.close();}])attempt(fn);files.length=0;facts=undefined;return errors;};
 const optional=(suffix:string,cap:number)=>{
  const leaf=name+suffix;
  if(borrowedCompanions!==undefined){
   const file=borrowedCompanions.get(suffix);
   if(file===undefined){absent.push(leaf);return undefined;}
   if(file.parent!==parent||file.name!==leaf)throw new EngineError('INVALID_INPUT','borrowed companion belongs to another history');
   if(file.size>cap)throw new GatewayError('PRIVATE_FILE_TOO_LARGE',false,'history companion exceeds its size limit');
   confirmFile(file);borrowedFiles.push(file);companionFiles.set(suffix,file);return file;
  }
  try{inspectStat(parent,leaf);}catch(e){if(codeOf(e)==='ENOENT'){absent.push(leaf);return undefined;}throw e;}
  const file=openChildFile(parent,leaf,cap);files.push(file);companionFiles.set(suffix,file);return file;
 };
 const bytes=(file:OpenedFile|undefined)=>{if(!file)return undefined;const buffer=dedicatedBuffer(file.size);releases.push(borrowCommandBuffers([buffer]));let at=0;for(const chunk of heldChunks(file)){buffer.set(chunk,at);at+=chunk.length;}return {bytes:buffer,label:resolve(parent.path,file.name)};};
 try{
  disconnect=connectCommandBuffers(ledger);
  const pin=bytes(optional('.head',131072)),anchors=optional('.anchors',64*1024*1024),migrated=bytes(optional('.migrated',131072)),witness=offline?undefined:bytes(optional('.witness.json',1024*1024));
  const history=borrowedHistory??openChildFile(parent,name,Number.MAX_SAFE_INTEGER);if(!borrowedHistory)files.push(history);confirmFile(history);
  const companions={...(pin?{pin}:{}),...(anchors?{anchors:{fd:anchors.fd,size:anchors.size,label:path+'.anchors'}}:{}),...(migrated?{migrated}:{}),...(witness?{witness}:{})};
  try{facts=openHeldHistoryFacts({history:{fd:history.fd,size:history.size},companions,witness:offline?false:'OFFLINE',...(options.historyId===undefined?{}:{historyId:options.historyId}),...(storageBinding?{storageBinding}:{})},{workParent:options.workParent,memoryLedger:ledger,storeOptions:{tempParent:options.workParent,bodyBudgetBytes:options.bodyBudgetBytes??THREE_COMMAND_BODY_BUDGET_BYTES,...(options.entityCacheBudgetBytes===undefined?{}:{entityCacheBudgetBytes:options.entityCacheBudgetBytes}),...(options.eventCacheEntries===undefined?{}:{eventCacheEntries:options.eventCacheEntries}),...(options.workFault===undefined?{}:{fault:options.workFault})}},{openMinimumPolicy:openGatewayFactsPolicy});}
  catch (error) { rethrowHistoryReadError(error); }
  const released=releaseBytes();if(released.length!==0)throwWithCleanup(released[0],released.slice(1),'FACTS_RELEASE_FAILED');stable();const core=facts;
  // 3A item 2 (review 3A-01): a failure of the gateway owner's own checks poisons the shared ledger at once.
  const guard=()=>{if(closed)throw new EngineError('READ_UNAVAILABLE','FACTS_CLOSED',{reason:'FACTS_CLOSED'});try{stable();core.identity();}catch(error){ledger.poison();throw error;}};
  // 3A item 1 (review 3A-01; PSEUDOCODE-06 common custody: keep a presence bit): the end check's failure is kept by a
  // presence bit, so a thrown undefined is a failure too: it stays primary, the close errors are attached in order, and
  // close never returns normally after it (snapshot then never reaches its trailer).
  return Object.freeze({facts:core,ledger,guard,companionFile(suffix:string){guard();return companionFiles.get(suffix);},close(){if(closed)return;let failed=false,failure:unknown;try{stable();}catch(e){failed=true;failure=e;ledger.poison();}closed=true;const errors=cleanup();if(failed)throwWithCleanup(failure,errors,'FACTS_AND_CLOSE_FAILED');if(errors.length)throwWithCleanup(errors[0],errors.slice(1),'FACTS_CLOSE_FAILED');}});
 }catch(error){closed=true;ledger.poison();throwWithCleanup(error,cleanup(),'FACTS_AND_CLOSE_FAILED');}
}
