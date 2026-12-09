/** Adapter boundary: one completed held-input owner; no State, fd, or private telemetry escapes. */
import {rmdirSync} from 'node:fs';
import {EngineError} from './errors.ts';
import {assertHistoryFactsMayOpen} from './history-facts-writer-fence.ts';
import {openHeldHistoryFacts} from './history-facts-held-owner.ts';
import type {CapturedHistoryFactsInput} from './history-facts-held-input.ts';
import type {CommandMemoryReport} from './history-memory-report.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
import {newWorkParent,releaseWorkParent} from './s1/work-file-recovery.ts';
import {windowsFileRules,windowsWorkToken,type WindowsScratch} from './platform.ts';
export type HistoryFactsInput=CapturedHistoryFactsInput;
type Owner=ReturnType<typeof openHeldHistoryFacts>;
export type HistoryFacts=Readonly<{
 identity:Owner['identity'];storage:Owner['storage'];positions:Owner['positions'];
 admittedCalls:Owner['admittedCalls'];capacity:Owner['capacity'];dutySummary:Owner['dutySummary'];
 recordReads:Owner['recordReads'];issued:Owner['issued'];
 memory():CommandMemoryReport;
 close():void;
}>;
const closedError=():never=>{throw new EngineError('READ_UNAVAILABLE','FACTS_CLOSED',{reason:'FACTS_CLOSED'});};
// f21: the token of a Windows cause (EPERM, EBUSY) from newWorkParent('facts') is passed on; elsewhere no token, as before.
const workFailure=(reason:'WORK_SPACE_UNAVAILABLE'|'WORK_FILE_IO',token?:string)=>new EngineError('READ_UNAVAILABLE','history facts temporary workspace is unavailable',token===undefined?{reason}:{reason,token});
export function openHistoryFacts(input:HistoryFactsInput):HistoryFacts{
 assertHistoryFactsMayOpen();let parent:string;
 // f21 (MR-192 (a)): on Windows the F parent's ACL notes are read before any ledger exists; their buffers are held here and
 // shown to the owner's ledger with the held input's bytes once it opens.
 const heldNotes:Uint8Array[]=[];const holdNotes:WindowsScratch=(buffers,use)=>{heldNotes.push(...buffers);return use();};
 try{parent=newWorkParent('facts',windowsFileRules()?holdNotes:undefined);}catch(error){throw workFailure('WORK_SPACE_UNAVAILABLE',windowsWorkToken(error));}
 const removeParent=()=>{releaseWorkParent(parent);rmdirSync(parent);};
 let owner:Owner;
 try{owner=openHeldHistoryFacts(input,{workParent:parent,...(heldNotes.length===0?{}:{heldNotes})});}
 catch(error){const cleanup:unknown[]=[];try{removeParent();}catch{cleanup.push(workFailure('WORK_FILE_IO'));}return throwWithCleanup(error,cleanup,'FACTS_OPEN_AND_CLOSE_FAILED');}
 let closed=false;
 const guard=()=>{if(closed)closedError();};
 return Object.freeze({
  identity(){guard();return owner.identity();},storage(){guard();return owner.storage();},
  positions(input:unknown){guard();return owner.positions(input);},
  admittedCalls(input:unknown){guard();return owner.admittedCalls(input);},
  capacity(){guard();return owner.capacity();},dutySummary(){guard();return owner.dutySummary();},
  recordReads(input:unknown){guard();return owner.recordReads(input);},issued(input:unknown){guard();return owner.issued(input);},
  memory(){guard();return owner.memory();},
  close(){if(closed)return;closed=true;const errors:unknown[]=[];
   try{owner.close();}catch(error){errors.push(error);}
   try{removeParent();}catch{errors.push(workFailure('WORK_FILE_IO'));}
   if(errors.length)throwWithCleanup(errors[0],errors.slice(1),'FACTS_CLOSE_FAILED');
  },
 });
}
