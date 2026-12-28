import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {createEvidenceContext,intentDecisionEvidence,sessionLifecycleEvidence,tenureLifecycleEvidence,agentLifecycleEvidence,MAX_RESULT_EVIDENCE,boundedResult,simpleDenial} from '../src/authority-evidence.ts';
const wrap=e=>boundedResult(simpleDenial('v','REPLAY_VERIFIED','INTENT_MISMATCH',e),'v','REPLAY_VERIFIED');
test('capped denial evidence gives the same decision at and above the output boundary',()=>{
 for(const n of [4095,4096,4097,6000])for(const type of ['TRANSACTION_INTENT_DECLARED','RUNTIME_SESSION_ADMITTED','ROLE_TRANSFERRED','AGENT_CREATED']){
  const events=Array.from({length:n},(_,i)=>({id:`e${i}`,type,data:{intentId:`i${i}`,actorId:'a',nonce:`n${i}`,agentId:'a',sessionId:'s',roleId:'r',roleTenureId:'t',fromRoleTenureId:'t',toRoleTenureId:'t'}}));
  const state={format:'irontrellis-event/2',events,eventHistoryHashes:events.map((_,i)=>`h${i}`),head:{hash:`h${n-1}`}};
  const ctx=createEvidenceContext(state);
  const get=limit=>type==='TRANSACTION_INTENT_DECLARED'?intentDecisionEvidence(ctx,'a',undefined,undefined,limit):type==='RUNTIME_SESSION_ADMITTED'?sessionLifecycleEvidence(ctx,'a','s',limit):type==='ROLE_TRANSFERRED'?tenureLifecycleEvidence(ctx,'r','t',limit):agentLifecycleEvidence(ctx,'a',limit);
  assert.deepEqual(wrap(get(MAX_RESULT_EVIDENCE)),wrap(get(undefined)),`${type} ${n}`);
 }
});
test('large matching selector stops after the decisive count',()=>{
 const n=20000;let reads=0;
 const base=Array.from({length:n},(_,i)=>({id:`e${i}`,type:'TRANSACTION_INTENT_DECLARED',data:{intentId:`i${i}`,actorId:'a',nonce:`n${i}`}}));
 const events=new Proxy(base,{get(t,k,r){if(typeof k==='string'&&/^\d+$/.test(k))reads++;return Reflect.get(t,k,r);}});
 const state={format:'irontrellis-event/2',events,eventHistoryHashes:base.map((_,i)=>`h${i}`),head:{hash:`h${n-1}`}};
 const ctx=createEvidenceContext(state);reads=0;
 const e=intentDecisionEvidence(ctx,'a',undefined,undefined,MAX_RESULT_EVIDENCE);
 assert.equal(e.length,MAX_RESULT_EVIDENCE+1);
 assert.ok(reads<=2*(MAX_RESULT_EVIDENCE+1),`reads ${reads}`);
 assert.equal(wrap(e).code,'OUTPUT_LIMIT_EXCEEDED');
});
