import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {replay, applyEvent} from '../src/replay.ts';
import {admissionEventCollision} from '../src/authority.ts';
import {stateRecordsOf} from '../src/state-records.ts';
import {rebuildReplayState} from '../src/state-rebuild.ts';
const events=JSON.parse(readFileSync(join(import.meta.dirname,'../../../conformance/v2-g3/histories/budget-v2.json'),'utf8'));
test('fresh and colliding event ids agree with the original scan across accepted prefixes',()=>{
 const state=replay(events.slice(0,1)).state;
 for(let i=1;i<=events.length;i++){
  if(i>1)assert.equal(applyEvent(state,events[i-1]).ok,true);
  assert.equal(state.eventPositionsById.size,state.events.length);
  for(const id of ['absent-id',state.events[0].id,state.events.at(-1).id]) {
   const before=state.events.some(e=>e.id===id), after=admissionEventCollision(state,id)!==undefined;
   assert.equal(after,before,`prefix ${i}, ${id}`);
  }
  const records=stateRecordsOf(state).map(({kind,key,record})=>({kind,key,record}));
  const rebuilt=rebuildReplayState(records,events);
  assert.equal(rebuilt.eventPositionsById.size,rebuilt.events.length);
  assert.equal(admissionEventCollision(rebuilt,'absent-id'),undefined);
  assert.notEqual(admissionEventCollision(rebuilt,rebuilt.events.at(-1).id),undefined);
 }
});
test('a complete event index avoids scanning fresh ids; an incomplete index falls back',()=>{
 const state=replay(events.slice(0,8)).state;
 let visited=0;
 state.events=new Proxy(state.events,{get(t,k,r){if(k==='some')return fn=>Array.prototype.some.call(t,(...a)=>{visited++;return fn(...a);});return Reflect.get(t,k,r);}});
 assert.equal(admissionEventCollision(state,'absent-id'),undefined); assert.equal(visited,0);
 state.eventPositionsById.delete(state.events[1].id);
 assert.notEqual(admissionEventCollision(state,state.events[1].id),undefined); assert.equal(visited,2);
});
