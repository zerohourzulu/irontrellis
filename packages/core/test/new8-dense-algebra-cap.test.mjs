import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {createEvidenceContext,narrowedDecisionEvidence,MAX_RESULT_EVIDENCE,boundedResult,simpleDenial} from '../src/authority-evidence.ts';
const wrap=e=>boundedResult(simpleDenial('v','REPLAY_VERIFIED','NO_AUTHORITY',e),'v','REPLAY_VERIFIED');
const binding={runtimeSessionId:'s',roleId:'r',roleTenureId:'t',intentId:'i',nonce:'n'};
test('bounded algebra evidence preserves final result across dense boundaries and duplicate selectors',()=>{
 for(const n of [4094,4095,4096,4097,6000]){
  const events=Array.from({length:n},(_,i)=>({id:`e${i}`,type:i===0?'DEPLOYMENT_INITIALIZED':'CONTROL_EPOCH_ADVANCED',data:{agentId:'a',sessionId:'s'}}));
  const state={format:'irontrellis-event/2',events,eventHistoryHashes:events.map((_,i)=>`h${i}`),head:{hash:`h${n-1}`}};
  const ctx=createEvidenceContext(state),positions=[1,1,n-1];
  const full=narrowedDecisionEvidence(ctx,'a',positions,binding);
  const bounded=narrowedDecisionEvidence(ctx,'a',positions,binding,MAX_RESULT_EVIDENCE);
  assert.deepEqual(wrap(bounded),wrap(full),`n ${n}`);
 }
});
test('legacy contexts still scan binding-relevant events without selector index',()=>{
 const events=[{id:'genesis',type:'DEPLOYMENT_INITIALIZED',data:{}},{id:'session',type:'RUNTIME_SESSION_ADMITTED',data:{agentId:'a',sessionId:'s'}},{id:'head',type:'OTHER',data:{}}];
 const state={format:'continuity-event/0.2',events,eventHistoryHashes:['h0','h1','h2'],head:{hash:'h2'}};
 const result=narrowedDecisionEvidence(createEvidenceContext(state),'a',[],binding);
 assert.deepEqual(result.map(r=>r.eventId),['genesis','head','session']);
});
