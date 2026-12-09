/** Additive format-2 query adapter only. NOT the complete normative HistoryFacts identity/memory/ordinary-format contract. */
import {EngineError} from "@ramex-labs/irontrellis/internal-memory/gateway";
import{openInspectHistoryFacts,requireLiveInspectFacts,type InspectFactsOptions}from './inspect-history-facts.ts';
import type{HistoryFactsIdentity}from './inspect-facts-types.ts';
import type{AdmittedCallsPage} from "@ramex-labs/irontrellis/internal-memory/gateway";
import type{RecordReadSelector} from "@ramex-labs/irontrellis/internal-memory/gateway";
const guards=new WeakMap<object,()=>void>();
const unavailable=():never=>{throw new EngineError('READ_UNAVAILABLE','FACTS_UNAVAILABLE',{reason:'FACTS_UNAVAILABLE'});};
const closedError=():never=>{throw new EngineError('READ_UNAVAILABLE','FACTS_CLOSED',{reason:'FACTS_CLOSED'});};
/** Factory identity, never the marker's spelling or structural equality, admits this partial query surface. */
export function requireLiveHistoryFactsQueryAdapter(value:unknown):void{
 if(value===null||typeof value!=='object')unavailable();const guard=guards.get(value as object);if(guard===undefined)unavailable();guard!();
}
export function openHistoryFactsQueryAdapter(historyPath:string,options:InspectFactsOptions){
 const backend=openInspectHistoryFacts(historyPath,options);if(backend.kind!=='DIRECT')return backend;
 let closed=false;const check=()=>{if(closed)closedError();};const live=()=>{check();requireLiveInspectFacts(backend);};
 const adapter=Object.freeze({kind:'FORMAT2_QUERY_ADAPTER' as const,
  identity:():HistoryFactsIdentity=>{check();return backend.fullIdentity();},
  storage:()=>{check();return backend.boundStorage();},
  positions:(requested:readonly number[])=>{check();return backend.positions(requested).rows;},
  /** Opt-in engineering page proposal; 0..64 total occurrences. Existing positions stays unchanged. */
  positionsPage:(requested:readonly number[])=>{check();return backend.positionsPage(requested).rows;},
  admittedCalls:(input:unknown):AdmittedCallsPage=>{check();return backend.admittedCalls(input);},
  recordReads:(selectors:readonly RecordReadSelector[])=>{check();return backend.recordReads(selectors);},
  issued:(batch:unknown)=>{check();return backend.issued(batch);},
  capacity:()=>{check();return backend.capacity();},dutySummary:()=>{check();return backend.dutySummary();},
  close:()=>{if(closed)return;closed=true;backend.close();},
 });guards.set(adapter,live);return adapter;
}
export type HistoryFactsQueryAdapter=Extract<ReturnType<typeof openHistoryFactsQueryAdapter>,{kind:'FORMAT2_QUERY_ADAPTER'}>;
