import assert from 'node:assert/strict';
import {openSync,closeSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createOrdinaryReplayState} from '../../src/state.ts';
import {installEntityRuntime,entityRuntime} from '../../src/entity-runtime.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {historyIdentity} from '../../src/s1/foundation.ts';
import {applyEvent} from '../../src/replay.ts';

const [file,catalogue,mode]=process.argv.slice(2);
const forms=JSON.parse(readFileSync(catalogue));
const bytes=readFileSync(file);
const events=file.endsWith('.jsonl') ? bytes.toString().trimEnd().split('\n').map(l=>JSON.parse(l).event) : JSON.parse(bytes);
const create=()=>createOrdinaryReplayState('irontrellis-event/2');
const ordinary=create();
const planned=['--planned','--held-planned','--wrong-refusal'].includes(mode);
const fd=mode==='--held-planned'?openSync(file,'r'):undefined;
let offset=0;
const bounded=installEntityRuntime(create(),{memoryLedger:new OwnerMemoryLedger({stage3A:true}),entityCacheBudgetBytes:0,
  bodyBudgetBytes:0,eventCacheEntries:1,plannedRootsOnly:planned,
  ...(fd===undefined?{}:{heldEvents:{fd,identity:historyIdentity(fd)}}),plannedPositions:{values:new Float64Array([0]),count:1}});
const runtime=entityRuntime(bounded);
const counts={};
function observe(name,n) {
  const row=counts[name]??={checks:0,maxLength:0};
  row.checks++;row.maxLength=Math.max(row.maxLength,n);
}
function orderedList(name,a,b) {
  if(a===undefined){assert.equal(b,undefined,name);return;}
  assert.equal(b.length,a.length,name+' length');
  assert.deepEqual(Reflect.ownKeys(b),Reflect.ownKeys(a),name+' own keys');
  const expected=Array.from(a);
  const observed=[...b];
  if(mode==='--wrong-order'&&name==='events'&&a.length>1)observed.reverse();
  assert.deepEqual(observed,expected,name+' default order');
  assert.deepEqual([...b.keys()],[...a.keys()],name+' keys');
  assert.deepEqual([...b.values()],expected,name+' values');
  assert.deepEqual([...b.entries()],[...a.entries()],name+' entries');
  const receiver={},visited=[];
  b.forEach(function(v,i,owner){assert.equal(this,receiver);assert.equal(owner,b);visited.push([i,v]);},receiver);
  assert.deepEqual(visited,[...a.entries()],name+' forEach');
  for(let i=0;i<a.length;i++)assert.deepEqual(b[i],a[i],name+' index '+i);
  observe(name,b.length);
}
function checkRefusal(name,op) {
  const rootRead=name.startsWith('stateRoots ') || name==='rootLog.rootAt';
  const reason=rootRead?'PROJECTION_UNSUPPORTED':'FACTS_UNAVAILABLE';
  assert.throws(op,error=>error.code==='READ_UNAVAILABLE' &&
    error.detail?.reason===(mode==='--wrong-refusal'?'INVALID_INPUT':reason) &&
    (!rootRead || error.detail.field==='stateRoots'),name+' expected refusal');
  observe(name,0);
}
function plannedList(name,a,b) {
  assert.equal(b.length,a.length);
  assert.deepEqual([...b.keys()],[...a.keys()]);
  const head=a.length-1;
  for(const i of [0,head])assert.deepEqual(b[i],a[i],name+' retained position '+i);
  assert.equal(b[a.length],undefined);
  assert.ok(head>1);
  for (const [op,read] of Object.entries({index:()=>b[1],iterator:()=>[...b],values:()=>[...b.values()],
    entries:()=>[...b.entries()],forEach:()=>b.forEach(()=>{})})) checkRefusal(name+' '+op,read);
  if(name==='projectionHeads')checkRefusal(name+' ownKeys',()=>Reflect.ownKeys(b));
  else assert.deepEqual(Reflect.ownKeys(b),Reflect.ownKeys(a),name+' ownKeys');
  observe(name, b.length);
}
function checkState(){
  for(const name of forms.lists) {
    if(planned&&['projectionHeads','stateRoots'].includes(name))plannedList(name,ordinary[name],bounded[name]);
    else orderedList(name,ordinary[name],bounded[name]);
  }
  for(const name of ['hashes','events'])orderedList('shadow.'+name,ordinary.shadow?.[name],bounded.shadow?.[name]);
  for(const name of forms.nested){
    for(const key of ordinary[name].keys()){
      const a=ordinary[name].get(key), b=bounded[name].get(key);
      assert.deepEqual([...b],[...a],name+' nested order');
      observe(name+' members',[...a].length);
    }
  }
  const a=ordinary.sortedRecordKeys,b=bounded.sortedRecordKeys,keys=[...a];
  assert.equal(b.length,a.length);
  assert.deepEqual([...b],keys,'sortedRecordKeys iterator');
  assert.deepEqual(b.map(k=>k),keys);
  assert.deepEqual([...b.clone()],keys);
  for(const [i,k] of keys.entries()){assert.ok(b.has(k));assert.equal(b.rank(k),a.rank(k));assert.equal(a.rank(k),i);}
  observe('sortedRecordKeys',keys.length);
  const head=ordinary.events.length-1;
  for(const p of new Set([0,Math.floor(head/2),head])){
    if(planned&&p!==head){
      if(p!==0)checkRefusal('rootLog.rootAt',()=>bounded.rootLog.rootAt(p));
      checkRefusal('rootLog.entriesAt',()=>bounded.rootLog.entriesAt(p));
    }else{
      assert.equal(bounded.rootLog.rootAt(p),ordinary.rootLog.rootAt(p),'rootLog.rootAt');
      assert.deepEqual(bounded.rootLog.entriesAt(p),ordinary.rootLog.entriesAt(p),'rootLog ordered entries');
    }
  }
  assert.equal(bounded.rootLog.rootAt(head+1),undefined);
  assert.equal(bounded.rootLog.entriesAt(head+1),undefined);
  assert.equal(bounded.rootLog[Symbol.iterator],undefined);
  observe('rootLog',head+1);
}
try {
  for(const [p,e] of events.entries()){
    if(fd!==undefined){
      const end=bytes.indexOf(10,offset)+1;
      assert.ok(end>offset,'complete held line');
      runtime.eventPayloads.offer(p,offset,end);
      offset=end;
    }
    for(const state of [ordinary,bounded]){
      const r=applyEvent(state,e);
      assert.ok(r.ok,JSON.stringify(r.ok?null:r));
    }
    if(planned&&p===0)runtime.read(()=>{assert.equal(bounded.stateRoots[0],ordinary.stateRoots[0]);});
    if(p===events.length-1||(!planned&&(e.type==='WITNESSES_BOUND'||(ordinary.shadow&&p===1)))){
      runtime.read(checkState);
    }
  }
  if(fd!==undefined)assert.equal(offset,bytes.length);
}finally{try{runtime.close();}finally{if(fd!==undefined)closeSync(fd);}}
console.log(JSON.stringify({file,mode:mode??'full',sha256:createHash('sha256').update(bytes).digest('hex'),events:events.length,counts},null,2));
