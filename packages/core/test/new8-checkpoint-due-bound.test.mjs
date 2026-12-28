import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { checkpointDue, replay } from '../src/index.ts';
const events=JSON.parse(readFileSync(join(import.meta.dirname,'../../../conformance/v2-g3/histories/budget-v2.json'),'utf8'));
test('checkpoint-due shortcut agrees with original count for each accepted prefix',()=>{
 for(let n=1;n<=events.length;n++) {
  const r=replay(events.slice(0,n)); assert.equal(r.status,'ACCEPTED');
  for(const every of [1,2,4,10,100]) {
   const s=r.state; s.genesis={...s.genesis,checkpointPolicy:{everyEvents:every}};
   let count=0; for(let p=s.head.position;p>=0 && s.events[p].type!=='STATE_CHECKPOINT';p--)count++;
   const due=checkpointDue(s);
   assert.equal(due!==undefined,count>=every,`prefix ${n} interval ${every}`);
   if(due!==undefined)assert.equal(due.eventsSinceCheckpoint,count);
  }
 }
});
test('checkpoint-due avoids reading history when interval exceeds total length',()=>{
 let reads=0;
 const state=replay(events.slice(0,3)).state;
 state.genesis={...state.genesis,checkpointPolicy:{everyEvents:4}};
 state.events=new Proxy(state.events,{get(t,k,r){if(typeof k==='string' && /^\d+$/.test(k))reads++;return Reflect.get(t,k,r);}});
 assert.equal(checkpointDue(state),undefined);
 assert.equal(reads,0);
});
