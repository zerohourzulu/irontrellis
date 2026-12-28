import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { replay, applyEvent, forkReplayState } from '../src/replay.ts';
import { forkReplayStatePrivate } from '../src/state.ts';
import { evidenceFor } from '../src/authority.ts';
import { createEvidenceContext, evidenceContextFor, inheritExportEvidenceState, markExportEvidenceState,
  agentLifecycleEvidence, sessionLifecycleEvidence, tenureLifecycleEvidence, intentDecisionEvidence,
  narrowedDecisionEvidence, decisionEvidence } from '../src/authority-evidence.ts';

function queries(ctx) {
 const result=[];
 for(const actor of ['spender','bea','a0','a1','none']) {
  result.push(agentLifecycleEvidence(ctx,actor));
  for(const suffix of ['1','2','none']) {
   const binding={runtimeSessionId:`session:${suffix}`,roleId:'reviewer',roleTenureId:`shift:${suffix}`,intentId:`intent:${suffix}`,nonce:`nonce:${suffix}`};
   result.push(sessionLifecycleEvidence(ctx,actor,binding.runtimeSessionId),tenureLifecycleEvidence(ctx,binding.roleId,binding.roleTenureId),intentDecisionEvidence(ctx,actor,binding.intentId,binding.nonce),intentDecisionEvidence(ctx,actor),narrowedDecisionEvidence(ctx,actor,[],binding));
  }
 }
 result.push(decisionEvidence(ctx));return result;
}
const check=state=>assert.deepEqual(queries(evidenceContextFor(state)),queries(createEvidenceContext(state)));
const hash=i=>`h${i}`;
const initial=()=>({format:'irontrellis-event/2',events:[{id:'genesis',type:'DEPLOYMENT_INITIALIZED',data:{}}],eventHistoryHashes:[hash(0)],head:{position:0,hash:hash(0)}});
const append=(s,event)=>{const p=s.events.length;s.events.push(event);s.eventHistoryHashes.push(hash(p));s.head={position:p,hash:hash(p)};};
const clone=state=>{const child={...state,events:state.events.slice(),eventHistoryHashes:state.eventHistoryHashes.slice(),head:{...state.head}};inheritExportEvidenceState(state,child);return child;};

test('successor evidence: seeded randomized index histories match a full rebuild, with isolated siblings and descendants',()=>{
 let seed=0x41c527;const next=n=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed%n};
 const types=['AGENT_CREATED','AGENT_TERMINATED','CONTROL_EPOCH_ADVANCED','RUNTIME_SESSION_ADMITTED','ROLE_CREATED','AGENT_APPOINTED','AGENT_UNAPPOINTED','ROLE_TRANSFERRED','TRANSACTION_INTENT_DECLARED','TRANSACTION_INTENT_ADMITTED','AUTHORITY_REVOKED','OWNER_KEYS_ROTATED','OTHER'];
 const state=initial();
 for(let i=0;i<160;i++) {
  const actor=`a${next(3)}`,suffix=String(next(3)+1),nonce=`nonce:${suffix}`;
  const event={id:`random:${i}`,type:types[next(types.length)],data:{agentId:actor,actorId:actor,sessionId:`session:${suffix}`,roleId:'reviewer',roleTenureId:`shift:${suffix}`,fromRoleTenureId:'shift:1',toRoleTenureId:'shift:2',intentId:`intent:${suffix}`,nonce,authorizationProof:{request:{actorId:actor},nonce}}};
  check(state);const before=queries(evidenceContextFor(state));const left=clone(state),right=clone(state);
  append(left,event);check(left);assert.deepEqual(queries(evidenceContextFor(state)),before);
  append(right,{...event,id:`sibling:${i}`,data:{...event.data,agentId:'bea'}});check(right);check(left);
  const grandchild=clone(left);append(grandchild,{id:`descendant:${i}`,type:'OTHER',data:{}});check(grandchild);check(left);
  append(state,event);check(state);
 }
});

test('successor evidence: committed prefix replacement and truncation discard cached indexes',()=>{
 const s=initial();append(s,{id:'old-agent',type:'AGENT_CREATED',data:{agentId:'bea'}});check(s);
 s.events[1]={id:'new-agent',type:'AGENT_CREATED',data:{agentId:'spender'}};s.eventHistoryHashes[1]='replacement';s.head={position:1,hash:'replacement'};check(s);
 s.events.length=1;s.eventHistoryHashes.length=1;s.head={position:0,hash:hash(0)};check(s);
});

test('successor evidence: fork extension does not revisit prefix binding bodies and export binding remains lazy',()=>{
 const s=initial();let reads=0;
 append(s,new Proxy({id:'role',type:'ROLE_CREATED',data:{roleId:'reviewer'}},{get(o,k,r){if(k==='data')reads++;return Reflect.get(o,k,r)}}));
 evidenceContextFor(s);reads=0;const fork=clone(s);append(fork,{id:'new-agent',type:'AGENT_CREATED',data:{agentId:'bea'}});
 tenureLifecycleEvidence(evidenceContextFor(fork),'absent','absent');assert.equal(reads,0,'inherited selector map must avoid rescanning unrelated prefix bodies');
 const exported=initial();append(exported,s.events[1]);markExportEvidenceState(exported);reads=0;
 const exportFork=clone(exported);assert.equal(reads,0);tenureLifecycleEvidence(evidenceContextFor(exportFork),'reviewer','shift:1');assert.ok(reads>0);
});

test('successor evidence: accepted signed-vector prefixes and both engine fork modes match full rebuilds',()=>{
 const root=join(import.meta.dirname,'../../../conformance');let accepted=0,rotations=0,revocations=0;
 for(const edition of ['v1-edition2','v2-g3','v2-regenerated']) {
  const dir=join(root,edition,'histories');let names;try{names=readdirSync(dir)}catch{continue}
  for(const name of names.filter(x=>x.endsWith('.json')&&(/budget|rotation|revo/.test(x)))) {
   const events=JSON.parse(readFileSync(join(dir,name),'utf8'));if(!Array.isArray(events))continue;
   const first=replay(events.slice(0,1));if(first.status!=='ACCEPTED')continue;const s=first.state;
   for(let n=1;n<=events.length;n++) {
    if(n>1&&!applyEvent(s,events[n-1]).ok)break;
    accepted++;if(events[n-1].type==='OWNER_KEYS_ROTATED')rotations++;if(events[n-1].type==='AUTHORITY_REVOKED')revocations++;
    check(s);assert.deepEqual(queries(evidenceFor(s)),queries(createEvidenceContext(s)));
    for(const f of [forkReplayState(s),forkReplayStatePrivate(s)])if(f) {
     check(f);if(n<events.length&&applyEvent(f,events[n]).ok)check(f);check(s);
    }
   }
  }
 }
 assert.ok(accepted>20);assert.ok(rotations>0,'signed rotation vector exercised');
 console.log(JSON.stringify({acceptedSignedPrefixes:accepted,rotations,revocations}));
});


test('successor evidence: marking an unqueried fork as export drops a normal parent binding index',()=>{
 const s=initial();let reads=0;
 append(s,new Proxy({id:'role',type:'ROLE_CREATED',data:{roleId:'reviewer'}},{get(o,k,r){if(k==='data')reads++;return Reflect.get(o,k,r)}}));
 evidenceContextFor(s);const f=clone(s);markExportEvidenceState(f);reads=0;
 const ctx=evidenceContextFor(f);assert.equal(reads,0);tenureLifecycleEvidence(ctx,'reviewer','none');assert.ok(reads>0);
});
