/** Owner-issued, admission-bound single-use recovery permits. All writes and consumption
 * must happen under the same history writer lock as adapter submission. */
import { linkSync, unlinkSync, renameSync, opendirSync, lstatSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { basename, join } from 'node:path';
import type { ContentHash, HistoryHead } from '@ramex-labs/irontrellis';
import { check, codeOf, data, durableCreate, exact, isPrivateMode, privateDirectory, readPrivate, same, syncDirectory } from './data.ts';
import { barrierRecordPresent, dispatchPaths, dispatchStarted, replyPresent, type AttemptPresent } from './dispatch-files.ts';

export type RecoveryPermit = Readonly<{ version:'irontrellis-mcp-recovery-permit/1'; operationId:string; historyId:ContentHash;
 admissionEventId:string; admissionHead:HistoryHead; approvedHead:HistoryHead; generation:string; expiresAt:number }>;
/** How long a permit is valid from the moment it is given. */
export const PERMIT_VALID_MS=15*60*1000;
const hash=(x:unknown):boolean=>typeof x==='string'&&/^0x[0-9a-f]{64}$/.test(x);
function valid(x:unknown):RecoveryPermit {
 const p=data<RecoveryPermit>(x);exact(p,['version','operationId','historyId','admissionEventId','admissionHead','approvedHead','generation','expiresAt']);
 for(const head of [p.admissionHead,p.approvedHead]){exact(head,['hash','position','canonicalTime']);check(hash(head.hash)&&Number.isSafeInteger(head.position)&&head.position>=0&&Number.isSafeInteger(head.canonicalTime)&&head.canonicalTime>=0,'ADMISSION_MISMATCH');}
 dispatchPaths('/tmp',p.operationId);
 check(p.version==='irontrellis-mcp-recovery-permit/1'&&hash(p.historyId)&&typeof p.admissionEventId==='string'&&p.admissionEventId.length>0&&hash(p.generation)&&Number.isSafeInteger(p.expiresAt)&&p.expiresAt>0,'ADMISSION_MISMATCH');
 return p;
}
function names(storage:string,operationId:string){const stem=basename(dispatchPaths(storage,operationId).attempt).replace(/\.attempt\.json$/,'');return {permit:join(storage,stem+'.recovery-permit.json'),used:join(storage,stem+'.recovery-used.json')};}
export function recoveryPermitPresent(storage:string,operationId:string):boolean {return dispatchStarted(names(storage,operationId).permit)||usedRecoveryPermitPresent(storage,operationId);}
/** Whether a permit of this operation was used. That happens only after the attempt was made, so without the attempt file it shows that a send had begun. */
export function usedRecoveryPermitPresent(storage:string,operationId:string):boolean {return dispatchStarted(names(storage,operationId).used);}
/** What an earlier call leaves beside the file of the attempt: its barrier record, the owner's permit that it used, or the kept reply. */
export function tracePresent(storage:string,operationId:string):boolean {return barrierRecordPresent(storage,operationId)||usedRecoveryPermitPresent(storage,operationId)||replyPresent(storage,operationId);}
/** Under the case history's exclusive writer lock, discard only orphaned,
 * owner-private single-link regular files with the exact generated renewal name.
 * An incomplete write can be empty, so parsing its contents is not required. */
function cleanupRenewalTemps(storage:string):void {
 let removed=false;const directory=opendirSync(storage);
 try {
  for(let entry=directory.readSync();entry!==null;entry=directory.readSync()) {
   if(!/^\.recovery-permit-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.tmp$/.test(entry.name))continue;
   const path=join(storage,entry.name);let stat;
   try { stat=lstatSync(path); } catch(e) { if(codeOf(e)==='ENOENT')continue;throw e; }
   if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||!isPrivateMode(stat.mode)||stat.size>131072||
      (typeof process.getuid==='function'&&stat.uid!==process.getuid()))continue;
   unlinkSync(path);removed=true;
  }
 } finally {try { directory.closeSync(); } finally { if(removed)syncDirectory(storage); }}
}
/** Only on the owner's word for one more send (--allow-possible-second-send). An unused permit that is there is always replaced: the gateway
 * counts a permit from before its last send as old, so one that kept its time would be refused although the owner has just said yes. */
export function createRecoveryPermit(storage:string,input:RecoveryPermit,_now:number,present:AttemptPresent):void {
 privateDirectory(storage);const p=valid(input),n=names(storage,p.operationId);
 check(!present(p.operationId)&&!dispatchStarted(n.used),'DISPATCH_STARTED');
 let existed=false;try{durableCreate(n.permit,p);}catch(e){if(codeOf(e)!=='EEXIST')throw e;existed=true;}
 let existing=valid(readPrivate(n.permit));
 if(existed){
  const {expiresAt:_old,approvedHead:_oldHead,...oldBinding}=existing,{expiresAt:_new,approvedHead:_newHead,...newBinding}=p;
  check(same(oldBinding,newBinding),'ADMISSION_MISMATCH');
  cleanupRenewalTemps(storage);
  const temp=join(storage,'.recovery-permit-'+randomUUID()+'.tmp'); try { durableCreate(temp,p); renameSync(temp,n.permit); syncDirectory(storage); } finally { try { unlinkSync(temp); } catch(e) { if(codeOf(e)!=='ENOENT') throw e; } }
  existing=valid(readPrivate(n.permit));check(same(existing,p),'ADMISSION_MISMATCH');
 } else { check(same(existing,p),'ADMISSION_MISMATCH'); cleanupRenewalTemps(storage); }
}
/** B2 packing (B2-PACKING-06 §2.1.4): the used permit, validated exactly as a permit is; the caller checks its binding. */
export function readUsedRecoveryPermit(storage:string,operationId:string):RecoveryPermit {
 privateDirectory(storage);const n=names(storage,operationId);return checkRecoveryPermit(readPrivate(n.used),operationId);
}
/** A permit's checks on a parsed value, for this operation: a live file or a packed member (B3 §5.1). */
export function checkRecoveryPermit(value:unknown,operationId:string):RecoveryPermit {const p=valid(value);check(p.operationId===operationId,'ADMISSION_MISMATCH');return p;}
export function readRecoveryPermit(storage:string,operationId:string):RecoveryPermit {
 privateDirectory(storage);const n=names(storage,operationId);check(!dispatchStarted(n.used),'DISPATCH_STARTED');const p=valid(readPrivate(n.permit));check(p.operationId===operationId,'ADMISSION_MISMATCH');return p;
}
/** Link is no-replace. Crashes with both links present leave an unreadable,
 * fail-closed marker; after unlink the used record excludes any future reuse. */
export function consumeRecoveryPermit(storage:string,expected:RecoveryPermit):void {
 privateDirectory(storage);const p=valid(expected),n=names(storage,p.operationId);check(dispatchStarted(dispatchPaths(storage,p.operationId).attempt),'DISPATCH_NOT_STARTED');
 check(same(readRecoveryPermit(storage,p.operationId),p),'ADMISSION_MISMATCH');
 linkSync(n.permit,n.used);syncDirectory(storage);unlinkSync(n.permit);syncDirectory(storage);
}

/** Remove an unused permit only after its matching no-dispatch closure is durable.
 * Caller verifies the closure and holds the history writer lock. */
export function clearClosedRecoveryPermit(storage:string,operationId:string,historyId:ContentHash,admissionEventId:string,admissionHead:HistoryHead,present:AttemptPresent):boolean {
 privateDirectory(storage);const n=names(storage,operationId);
 check(!present(operationId)&&!dispatchStarted(n.used),'DISPATCH_STARTED');
 if(!dispatchStarted(n.permit)) return false;
 const p=readRecoveryPermit(storage,operationId);
 check(p.historyId===historyId&&p.admissionEventId===admissionEventId&&same(p.admissionHead,admissionHead),'ADMISSION_MISMATCH');
 unlinkSync(n.permit);syncDirectory(storage);return true;
}
