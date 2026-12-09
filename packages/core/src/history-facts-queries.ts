import {observeFactsOutput} from './facts-output-accounting.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
/** Private queries over a completed, guarded Core replay. No State or descriptor escapes. */
import {types} from 'node:util';
import {EngineError} from './errors.ts';
import {captureData} from './input.ts';
import {capacityOf} from './capacity.ts';
import {captureAdmittedCallsInput} from './admitted-call-pages.ts';
import {captureRecordReadSelector,projectRecordReadFacts} from './record-read-facts.ts';
import type {CombinedReplaySession} from './combined-replay-session.ts';
import type {ContentHash,HistoryHead} from './types.ts';
/** Only called on captureData output: preserve detached frozen data, with no inherited optional members. */
function ownFactsData(value:unknown):unknown{
 if(value===null||typeof value!=='object')return value;
 if(Array.isArray(value))return Object.freeze(value.map(ownFactsData));
 const out:Record<string,unknown>=Object.create(null);
 for(const key of Object.keys(value))Object.defineProperty(out,key,{value:ownFactsData(Object.getOwnPropertyDescriptor(value,key)!.value),enumerable:true});
 return Object.freeze(out);
}
export function createHistoryFactsQueries(owner:CombinedReplaySession, guard:()=>void, stable:()=>void,
 identity:Readonly<{historyId:ContentHash;head:HistoryHead;bytes:number;sha256:string}>,
 binding:Readonly<{slot:string;id?:ContentHash|undefined}>|undefined,ledger?:OwnerMemoryLedger,
 /** Review 3A-02 finding 1: the owner's failure boundary around everything after the caller's input is checked. */
 owned:<T>(work:()=>T)=>T=work=>work()){
 const issued=new WeakSet<object>();let sequence=0;
 return Object.freeze({
  capacity(){guard();return owned(()=>observeFactsOutput(ledger,owner.withRead(state=>capacityOf(state)),1));},
  dutySummary(){guard();return owned(()=>observeFactsOutput(ledger,owner.dutySummary(),1));},
  admittedCalls(input:unknown){guard();const captured=captureAdmittedCallsInput(input);return owned(()=>{const page=owner.admittedCalls(captured);stable();return observeFactsOutput(ledger,page,page.rows.length);});},
  recordReads(input:unknown){
   guard();
   if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype||input.length<1||input.length>64||Reflect.ownKeys(input).length!==input.length+1)throw new EngineError('INVALID_INPUT');
   const selectors:ReturnType<typeof captureRecordReadSelector>[]=[];
   for(let i=0;i<input.length;i++){const d=Object.getOwnPropertyDescriptor(input,String(i));if(d===undefined||!Object.hasOwn(d,'value')||!d.enumerable)throw new EngineError('INVALID_INPUT');selectors.push(captureRecordReadSelector(d.value));}
   return owned(()=>{const rows=owner.withRead(state=>Object.freeze(selectors.map(selector=>{
    // The projection hides its own extraction failures behind a public refusal; a failure of the memory ledger during it (a
    // sample while a state read hydrates a record, or the ledger's accounting) is rethrown instead, as the primary error.
    const mark=typeof ledger?.failureMark==='function'?ledger.failureMark():undefined;let operation:ReturnType<typeof projectRecordReadFacts>;
    try{operation=projectRecordReadFacts(state,identity.historyId,binding,selector);}
    catch(error){const failure=mark===undefined?undefined:ledger!.failureSince(mark);if(failure!==undefined)throw failure.value;throw error;}
    let captured:unknown,detached:unknown;
    try{captured=captureData({selector,operation},65536,4096,16);detached=ownFactsData(captured);}
    catch{throw new EngineError('READ_UNAVAILABLE','FACTS_UNAVAILABLE',{reason:'FACTS_UNAVAILABLE'});}
    // Outside the capture's translation: the ledger's own failure (its sample included) stays the primary error.
    observeFactsOutput(ledger,[captured,detached],2);return detached as Readonly<{selector:typeof selector;operation:typeof operation}>;
   })));
   stable();const next=sequence+1;if(!Number.isSafeInteger(next))throw new EngineError('READ_UNAVAILABLE','FACTS_UNAVAILABLE',{reason:'FACTS_UNAVAILABLE'});
   const batch=Object.freeze({scope:'OFFLINE_COMPLETED_PASS' as const,pass:Object.freeze({historyId:identity.historyId,head:identity.head,bytes:identity.bytes,sha256:identity.sha256,batch:next}),rows});
   observeFactsOutput(ledger,batch,rows.length);sequence=next;issued.add(batch);return batch;});
  },
  issued(batch:unknown){guard();return typeof batch==='object'&&batch!==null&&issued.has(batch);},
 });
}
