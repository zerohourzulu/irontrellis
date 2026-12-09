import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {applyEvent} from '../../src/replay.ts';
import {createOrdinaryReplayState,foreignCredentialIds} from '../../src/state.ts';
import {installEntityRuntime,entityRuntime} from '../../src/entity-runtime.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {budgetPeriodRangeRows} from '../../src/budget-period-range.ts';

const [file, inventoryPath, control] = process.argv.slice(2);
const forms=JSON.parse(readFileSync(inventoryPath ?? new URL('./mem52-iteration-forms.json',import.meta.url)));
const bytes=readFileSync(file);
const events=file.endsWith('.jsonl')?bytes.toString().trimEnd().split('\n').map(l=>JSON.parse(l).event):JSON.parse(bytes);
const ordinary=createOrdinaryReplayState('irontrellis-event/2');
const bounded=installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'),{
  memoryLedger:new OwnerMemoryLedger({stage3A:true}),entityCacheBudgetBytes:0,bodyBudgetBytes:0,eventCacheEntries:1
});
const runtime=entityRuntime(bounded);
const ops=['keys','values','entries','iterator','forEach'];
const results={};
function normalize(field,value){
  if(field==='nonceReservationsByActor')return Array.from(value.entries());
  if(field==='capacityIntents')return Array.from(value);
  return value;
}
function run(map,op,project){
  if(op==='forEach'){
    const out=[];const receiver={};
    map.forEach(function(value,key,owner){
      assert.equal(this,receiver);assert.equal(owner,map);
      out.push(project([key,value]));
    },receiver);
    return out;
  }
  const seq=op==='iterator'?map[Symbol.iterator]():map[op]();
  return Array.from(seq,project);
}
function compare(name,form,a,b){
  const namedRefusal = error => error.code==='READ_UNAVAILABLE' &&
    error.detail?.reason==='PROJECTION_UNSUPPORTED' && error.detail.field===name;
  const row=results[name]??={observations:0,maxSize:0,refusals:0,operations:0};
  row.observations++;
  if(form!=='foreign'){
    assert.equal(b.size,a.size,name+' size');
    row.maxSize=Math.max(row.maxSize,a.size);
  }else{
    row.maxSize=Math.max(row.maxSize,a.size);
    assert.throws(()=>b.size,namedRefusal,name+' size');
    for(const id of a)assert(b.has(id));
    assert.equal(b.has('absent:m10'),false);
  }
  if(form==='membership'){
    assert.equal(b.has('absent:m10'),false);
    for(const [key,value] of a){
      assert.ok(b.has(key));
      assert.deepEqual(b.get(key),value,name+' lookup');
    }
  }
  for(const op of ops){
    const denied=form==='membership'||form==='foreign'||(form==='keysThenLookup'&&op!=='keys');
    if(denied){
      assert.throws(()=>run(b,op,x=>x),namedRefusal,name+' '+op);
      row.refusals++;continue;
    }
    const project=entry=>{
      if(op==='keys'||(op==='iterator'&&form==='set'))return entry;
      if(op==='values')return normalize(name,entry);
      return [entry[0],normalize(name,entry[1])];
    };
    const want=run(a,op,project);
    const got=run(b,op,project);
    assert.deepEqual(got,want,name+' '+op+' value and order');
    row.operations++;
  }
  if(form==='keysThenLookup'){
    for(const k of a.keys())assert.deepEqual([...b.get(k)],[...a.get(k)],name+' nested order');
  }
  if(name==='budgetUsage'){
    for(const id of new Set([...a.values()].map(v=>v.budgetId))){
      const expected=[...a.values()].filter(v=>v.budgetId===id).sort((a,b)=>a.periodIndex-b.periodIndex);
      assert.deepEqual([...budgetPeriodRangeRows(b,id,0,Number.MAX_SAFE_INTEGER)],expected);
    }
  }
}
try{
  for(const [position,event] of events.entries()){
    for(const s of [ordinary,bounded]){const r=applyEvent(s,event);assert(r.ok,JSON.stringify({position,r}));}
    if(position!==events.length-1&&event.type!=='STATE_CHECKPOINT'&&event.type!=='WITNESSES_BOUND')continue;
    runtime.read(()=>{
      if(control==='--added-map')ordinary.unlistedReplayMap=new Map();
      if(control==='--wrong-order'&&ordinary.eventPositionsById.size>=2){
        const positions=ordinary.eventPositionsById;
        const [first,value]=positions.entries().next().value;
        positions.delete(first);
        positions.set(first,value);
      }
      const names=Object.entries(ordinary).filter(([,v])=>v instanceof Map||v instanceof Set).map(([k])=>k).sort();
      assert.deepEqual(Object.keys(forms).sort(),names,'missing or extra replay map/set');
      for(const [name,form] of Object.entries(forms)){
        try {compare(name,form,ordinary[name],bounded[name]);}
        catch(error){throw new Error(file+' #'+position+' '+name+' '+error.message.slice(0,550),{cause:error});}
      }
      compare('foreignCredentials','foreign',foreignCredentialIds(ordinary),foreignCredentialIds(bounded));
    });
  }
}finally{runtime.close();}
console.log(JSON.stringify({file,sha256:createHash('sha256').update(bytes).digest('hex'),events:events.length,results},null,2));
