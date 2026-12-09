/** Private completed-pass canonical record projection; not State/Facts admission or a live store API. */
import{record,IronTrellisError}from './input.ts';
import{isIdentifier,isContentHash}from './canonical.ts';
import type{CompactRecordStore}from './s1/compact-record-store.ts';
export type AdmittedCallsInput=Readonly<{after:string|null;limit:number}>;
export type AdmittedCallRow=Readonly<{operationId:string;admissionPosition:number;termsCommitment:`0x${string}`|null}>;
export type AdmittedCallsPage=Readonly<{rows:readonly AdmittedCallRow[];next:string|null}>;
const unavailable=():never=>{throw new IronTrellisError('READ_UNAVAILABLE',false,'READ_UNAVAILABLE',Object.freeze({reason:'FACTS_UNAVAILABLE'}));};
const own=<T extends object>(fields:T):Readonly<T>=>Object.freeze(Object.assign(Object.create(null)as T,fields));
export function captureAdmittedCallsInput(input:unknown):AdmittedCallsInput{
 const value=record(input,['after','limit']);
 if(!(value.after===null||isIdentifier(value.after))||typeof value.limit!=='number'||!Number.isSafeInteger(value.limit)||value.limit<1||value.limit>4096)throw new IronTrellisError('INVALID_INPUT');
 return own({after:value.after as string|null,limit:value.limit});
}
/** Rows and one admitted lookahead only are retained. Unadmitted intents may require scanning; no per-call population sort/list. */
export function admittedCallsFromRecords(store:Pick<CompactRecordStore,'intentRecordsAfter'>,input:AdmittedCallsInput,events:number):AdmittedCallsPage{
 const rows:AdmittedCallRow[]=[];let more=false;
 for(const {key,record:body}of store.intentRecordsAfter(input.after)){
  if(!Object.hasOwn(body,'intentId')||body.intentId!==key||!isIdentifier(key)||!Object.hasOwn(body,'admissionPosition'))unavailable();
  const position=body.admissionPosition;if(position===null)continue;
  if(typeof position!=='number'||!Number.isSafeInteger(position)||position<0||position>=events||Object.is(position,-0))return unavailable();
  if(!Object.hasOwn(body,'termsCommitment')||!(body.termsCommitment===null||isContentHash(body.termsCommitment)))unavailable();
  if(rows.length===input.limit){more=true;break;}
  rows.push(own({operationId:key,admissionPosition:position,termsCommitment:body.termsCommitment as `0x${string}`|null}));
 }
 return own({rows:Object.freeze(rows),next:more?rows[rows.length-1]!.operationId:null});
}
