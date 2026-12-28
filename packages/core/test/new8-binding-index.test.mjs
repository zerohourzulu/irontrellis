import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {replay,forkReplayState} from '../src/replay.ts';
import {stateRecordsOf} from '../src/state-records.ts';
import {rebuildReplayState} from '../src/state-rebuild.ts';
import {createEvidenceContext,noteEvidenceEvent,narrowedDecisionEvidence,eventReference,sortedDistinctReferences,evidenceWhere,agentLifecycleEvidence,sessionLifecycleEvidence,tenureLifecycleEvidence,intentDecisionEvidence} from '../src/authority-evidence.ts';
const tenureTypes=new Set(['ROLE_CREATED','AGENT_APPOINTED','AGENT_UNAPPOINTED','ROLE_TRANSFERRED']);
const intentTypes=new Set(['TRANSACTION_INTENT_DECLARED','TRANSACTION_INTENT_ADMITTED']);
function old(ctx,actor,authority,binding){
 const events=ctx.state.events,refs=[eventReference(ctx,0)];
 for(let i=0;i<events.length;i++){
  const e=events[i],d=e.data;
  if(['AGENT_CREATED','AGENT_TERMINATED','CONTROL_EPOCH_ADVANCED'].includes(e.type)&&d.agentId===actor)refs.push(eventReference(ctx,i));
 }
 for(const p of authority)refs.push(eventReference(ctx,p));
 if(binding)for(let i=0;i<events.length;i++){
  const e=events[i],d=e.data;
  const session=((e.type==='AGENT_CREATED'||e.type==='AGENT_TERMINATED')&&d.agentId===actor)||((e.type==='RUNTIME_SESSION_ADMITTED'||e.type==='CONTROL_EPOCH_ADVANCED')&&(d.agentId===actor||d.sessionId===binding.runtimeSessionId));
  const tenure=tenureTypes.has(e.type)&&(d.roleId===binding.roleId||d.roleTenureId===binding.roleTenureId||d.fromRoleTenureId===binding.roleTenureId||d.toRoleTenureId===binding.roleTenureId);
  const values=e.type==='TRANSACTION_INTENT_DECLARED'?{intentId:d.intentId,actorId:d.actorId,nonce:d.nonce}:{intentId:d.intentId,actorId:d.authorizationProof?.request?.actorId,nonce:d.authorizationProof?.nonce};
  const intent=intentTypes.has(e.type)&&((binding.intentId===undefined?values.actorId===actor:values.intentId===binding.intentId)||(binding.nonce!==undefined&&values.actorId===actor&&values.nonce===binding.nonce));
  if(session||tenure||intent)refs.push(eventReference(ctx,i));
 }
 refs.push(eventReference(ctx,events.length-1));return sortedDistinctReferences(refs);
}
test('binding position index matches prior full scan through incremental growth',()=>{
 const types=['AGENT_CREATED','AGENT_TERMINATED','CONTROL_EPOCH_ADVANCED','RUNTIME_SESSION_ADMITTED','ROLE_CREATED','AGENT_APPOINTED','AGENT_UNAPPOINTED','ROLE_TRANSFERRED','TRANSACTION_INTENT_DECLARED','TRANSACTION_INTENT_ADMITTED','OTHER'];
 const state={format:'irontrellis-event/2',events:[{id:'genesis',type:'DEPLOYMENT_INITIALIZED',data:{}}],eventHistoryHashes:['h0'],head:{hash:'h0'}};
 const ctx=createEvidenceContext(state);
 for(let i=1;i<=500;i++){
  const actor=`a${i%5}`,id=`i${i%11}`,nonce=`n${i%7}`;
  const d={agentId:actor,sessionId:`s${i%7}`,roleId:`r${i%3}`,roleTenureId:`t${i%13}`,fromRoleTenureId:`t${(i+1)%13}`,toRoleTenureId:`t${(i+2)%13}`,actorId:actor,intentId:id,nonce,authorizationProof:{request:{actorId:actor},nonce}};
  state.events.push({id:`e${String(i).padStart(4,'0')}`,type:types[i%types.length],data:d});state.eventHistoryHashes.push(`h${i}`);state.head.hash=`h${i}`;noteEvidenceEvent(ctx,i);
  if(i%17===0)for(const b of [{runtimeSessionId:'s1',roleId:'r1',roleTenureId:'t1',intentId:'i1',nonce:'n1'},{runtimeSessionId:'s3',roleId:'r2',roleTenureId:'t7'},{runtimeSessionId:'s0',roleId:'r0',roleTenureId:'t0',intentId:'i0'}]){
   assert.deepEqual(narrowedDecisionEvidence(ctx,'a1',[2],b),old(ctx,'a1',[2],b),`prefix ${i}`);
   const agent=e=>(e.type==='AGENT_CREATED'||e.type==='AGENT_TERMINATED')&&e.data.agentId==='a1';
   const session=e=>agent(e)||((e.type==='RUNTIME_SESSION_ADMITTED'||e.type==='CONTROL_EPOCH_ADVANCED')&&(e.data.agentId==='a1'||e.data.sessionId===b.runtimeSessionId));
   const tenure=e=>tenureTypes.has(e.type)&&(e.data.roleId===b.roleId||e.data.roleTenureId===b.roleTenureId||e.data.fromRoleTenureId===b.roleTenureId||e.data.toRoleTenureId===b.roleTenureId);
   const intent=e=>{const d=e.data,v=e.type==='TRANSACTION_INTENT_DECLARED'?{id:d.intentId,actor:d.actorId,nonce:d.nonce}:{id:d.intentId,actor:d.authorizationProof?.request?.actorId,nonce:d.authorizationProof?.nonce};return intentTypes.has(e.type)&&((b.intentId===undefined?v.actor==='a1':v.id===b.intentId)||(b.nonce!==undefined&&v.actor==='a1'&&v.nonce===b.nonce));};
   assert.deepEqual(agentLifecycleEvidence(ctx,'a1'),evidenceWhere(ctx,agent));
   assert.deepEqual(sessionLifecycleEvidence(ctx,'a1',b.runtimeSessionId),evidenceWhere(ctx,session));
   assert.deepEqual(tenureLifecycleEvidence(ctx,b.roleId,b.roleTenureId),evidenceWhere(ctx,tenure));
   assert.deepEqual(intentDecisionEvidence(ctx,'a1',b.intentId,b.nonce),evidenceWhere(ctx,intent));
  }
 }
});

test('binding index matches full scan on signed replay, fork and rebuilt prefixes',()=>{
 const events=JSON.parse(readFileSync(join(import.meta.dirname,'../../../conformance/v2-g3/histories/budget-v2.json'),'utf8'));
 for(let n=1;n<=events.length;n++){
  const r=replay(events.slice(0,n));assert.equal(r.status,'ACCEPTED');
  const state=r.state, records=stateRecordsOf(state).map(({kind,key,record})=>({kind,key,record}));
  const fork=forkReplayState(state);assert.ok(fork);
  const rebuilt=rebuildReplayState(records,events);
  for(const s of [state,fork,rebuilt]){
   const ctx=createEvidenceContext(s);
   for(const binding of [{runtimeSessionId:'session:1',roleId:'reviewer',roleTenureId:'shift:1',intentId:'spend:1',nonce:'n1'}, {runtimeSessionId:'none',roleId:'none',roleTenureId:'none'}]){
    assert.deepEqual(narrowedDecisionEvidence(ctx,'spender',[],binding),old(ctx,'spender',[],binding),`prefix ${n}`);
   }
  }
 }
});
