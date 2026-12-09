/** Private scalar projection only; neither State nor completed-facts authentication.
 * The source owner supplies its guarded current State and SAME runtime's synchronous read.
 * Metadata iterator stays local; each duty scope releases values before the next key.
 */
import {inspectDutyPolicyState} from './duty-policy.ts';
import type {ReplayState} from './types.ts';
export function summarizeDutiesInReads(current:ReplayState,read:<T>(operation:()=>T)=>T){
  const byView:Record<string,number>={};let withPolicy=0,outstanding=0;
  const source=current.attemptDuties.keys();
  // Advancing the authenticated key iterator is I/O too: its failure must stop owner.
  // Keep native for-of primary/IteratorClose semantics; return forwards the same iterator.
  const keys:Iterable<string>={[Symbol.iterator](){return {next:()=>read(()=>source.next()),return:()=>source.return?.()??{done:true as const,value:undefined}};}};
  for(const id of keys)read(()=>{
    const view=inspectDutyPolicyState(current,id),key=view===null?'NO_POLICY':String(view.dutyDisposition);
    byView[key]=(byView[key]??0)+1;if(view!==null)withPolicy++;
    if(view===null?String(current.attemptDuties.get(id)!.record.status)==='OPEN':view.outstanding)outstanding++;
  });
  return read(()=>Object.freeze({total:current.attemptDuties.size,withPolicy,outstanding,byView:Object.freeze(byView)}));
}
