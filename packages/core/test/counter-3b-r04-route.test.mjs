// MEM-01 3B commit 5a (3B-R04; ruling D7): on a stage-3A ledger the logical index's namespace counts go through the counter
// table (CounterTier); every other ledger keeps the file-backed head class (LogicalCounts). The same script of committed
// logical rows gives the same namespace sizes on both; the table writes fewer packet bytes (only membership changes and
// settled or evicted values reach the index). Builder (Claude), 20 Nov 2026. No import of the new module, so this file
// states its reason on the parent (where the stage-3A index still uses the head class).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'counter-3b-r04-route-')));
const runtime=stage3A=>{const l=new OwnerMemoryLedger({stage3A}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp()});return {l,rt:entityRuntime(state)};};
function script(rt){
  const index=rt.index,sizes=[];
  for(let i=0;i<40;i++){index.begin();index.set('ns'+(i%3),'k'+i);if(i%5===4)index.delete('ns'+(i%3),'k'+(i-3));index.commit();sizes.push(['ns0','ns1','ns2'].map(n=>index.size(n)));}
  return sizes;
}
test('ROUTE: stage-3A namespace counts go through the counter table; option-off keeps the head class; same sizes',()=>{
  const on=runtime(true),off=runtime(false);
  assert.equal(on.rt.index.counts.constructor.name,'CounterTier','stage-3A: the counter table');
  assert.equal(off.rt.index.counts.constructor.name,'LogicalCounts','option-off: the head class (D7)');
  const a=script(on.rt),b=script(off.rt);assert.deepEqual(a,b,'the same namespace sizes after every event');
  const census=on.rt.index.counts.census();assert.ok(census.updates>0&&census.inserts>=3&&census.coldWrites<census.updates,JSON.stringify(census));
  assert.ok(on.rt.index.counts.backing.file.length<off.rt.index.counts.backing.file.length,'fewer packet bytes: '+on.rt.index.counts.backing.file.length+' < '+off.rt.index.counts.backing.file.length);
  on.rt.close();off.rt.close();
});
