// MEM-01 Stage 3A, blind delta review 3A-02 finding 4 (Medium; Coordinator RULINGS-10), Builder's coding agent. The pending
// map's spilled-row iterator polled the spill's own iterator but never forwarded an early return, so the spill's finalizer
// never released its iteration count: after one row and an early exit, 88 inserts and deletes left one active iterator,
// no compaction and 89 descriptor rows for one live entry. Now the close is forwarded (also through LogicalIndex.keys()
// restarting after a mutation), compaction resumes, and a close fault is this structure's failure.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {PendingLogicalMap,PENDING_UNITS} from '../src/pending-logical-map.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-delta-iter-')));
const row=(key,sequence)=>({name:'n',key,present:true,wasPresent:false,sequence});
function spilled(){const l=new OwnerMemoryLedger({stage3A:true}),p=new PendingLogicalMap(temp(),l);p.set('large',row('x'.repeat(PENDING_UNITS),0));assert.ok(p.installed!==undefined,'spilled');return {l,p};}
test('delta finding 4: an early exit from a spilled iterator releases the spill\'s iteration; later churn compacts the spill',()=>{
  const {l,p}=spilled(),it=p.values();assert.equal(it.next().done,false);it.return();
  for(let i=0;i<88;i++){p.set('k'+i,row('k'+i,i+1));p.delete('k'+i);}
  const m=p.installed.workFileMetrics();
  assert.ok(m.compactions>=1,'compaction resumed ('+m.compactions+')');assert.equal(m.entries,1);
  p.close();l.close();
});
test('delta finding 4: a live LogicalIndex.keys() iterator restarted by a mutation over a spilled pending map releases the old spill iteration',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});const rt=entityRuntime(s);
  rt.begin();rt.index.set('ns','x'.repeat(PENDING_UNITS));rt.index.set('ns','a');rt.index.set('ns','b');const spill=rt.index.pending.installed;assert.ok(spill!==undefined);
  const it=rt.index.keys('ns');assert.equal(it.next().done,false);rt.index.set('ns','c');assert.equal(it.next().done,false);it.return();
  for(let i=0;i<88;i++){rt.index.set('churn','k');rt.index.delete('churn','k');} // each re-add replaces the spill row: dead rows grow
  assert.ok(spill.workFileMetrics().compactions>=1,'compaction resumed');
  rt.commit();rt.close();l.close();
});
test('delta finding 4: a failing close of the spill\'s iterator on an early exit is reported and makes the map fail',()=>{
  const {l,p}=spilled(),CLOSE=new Error('SPILL_ITERATOR_CLOSE'),s=p.installed,values=s.values.bind(s);
  s.values=function(){const inner=values();const ret=inner.return.bind(inner);inner.return=(...a)=>{ret(...a);throw CLOSE;};return inner;};
  const it=p.values();it.next();assert.throws(()=>it.return(),e=>e===CLOSE);
  assert.throws(()=>p.get('large'),e=>e===CLOSE,'the map refuses with that failure');p.close();l.close();
});
