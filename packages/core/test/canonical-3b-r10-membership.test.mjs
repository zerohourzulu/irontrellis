// MEM-01 3B commit 12 (canonical membership without logical rows; first-set stamps; the first binding consumes the global
// logical sequence). On a stage-3A owner the canonical record view keeps no rows in the logical index: presence is the
// record store's exact find (stored records) and the event table's length (event records); first-set order is one stamp per
// member, the value the owner's logical sequence gave at its first binding (the same checked step), in 8-byte slots by
// store row id and by event position. Option-off owners keep the logical membership (D7). Builder (Claude), 20 Nov 2026.
// Rows:
//  ROWS        a stage-3A owner's canonical sets add no logical lookup or order row; option-off adds two per member; the
//              stamps census, the ledger provider (canonicalOrder) and the inventory row are exact.
//  MODEL       seeded differential (seed printed; IRONTRELLIS_TEST_R10_SEED) of canonical sets, replacements, deletes,
//              re-adds, logical sets, discarded events and enumerations under mutation, against an option-off owner, at
//              batches 4,096 (default), 256 and 1 (forced-low workspace): size, keys(), entries(), has() (malformed and
//              unrepresentable probes included), get() and the logical sequence equal after every event.
//  REPLAY      real format-2 histories (native and migrated prefixes) through the combined replay owner on both ledgers:
//              keys(), size, has() of every event key and the first key past the end equal; an event record is absent
//              until its table append and present after it (never at the provisional event push).
//  BLIND-9     one sequence value below exhaustion: a canonical first binding takes it and the next logical insert
//              refuses LOGICAL_INDEX_SEQUENCE_RANGE on both owners; at exhaustion the canonical insert itself refuses.
//  WORKSPACE   an enumeration batch is charged while live (16 bytes per handle) and released at its end, return or throw;
//              closing the owner drops the stamps.
// Red on 1d56e574 (the parent): no stamps (canonicalStamps undefined; canonical members are logical rows).
// Contrast mutant (receipts): a separate stamp counter (not the logical sequence): BLIND-9 and MODEL red.
import { fileURLToPath } from "node:url";
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {EventRecordTable} from '../src/canonical-record-backing.ts';
import {leafOf,positionKey,recordKey} from '../src/state-records.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'canonical-r10-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
const SEED=Number(process.env.IRONTRELLIS_TEST_R10_SEED??Math.floor(Math.random()*2**31));
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const outcome=fn=>{try{return {value:fn()};}catch(e){return {error:e?.message??String(e)};}};
/** A runtime driven without events: the view's joined position (the current event) is pinned to 0 on both owners. */
function runtime(stage3A,options={}){const l=new OwnerMemoryLedger(stage3A?{stage3A:true}:{}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true,...options});const rt=entityRuntime(state);Object.defineProperty(rt.canonicalRecords,'joinedAt',{value:()=>0});return {l,rt,state};}
const done=o=>{o.rt.close();o.l.close();};
const entry=(kind,key,record)=>Object.freeze({kind,key,record,leaf:leafOf(kind,key,record)});
const full=(kind,key)=>recordKey(kind,key);
/** One event of canonical and logical operations, committed (or discarded: the logical sets consume sequence values). */
function event(o,ops,discard=false){
  o.rt.begin();
  for(const op of ops){
    if(op[0]==='set'){const [,kind,key,record]=op;o.rt.canonicalRecords.set(full(kind,key),entry(kind,key,record));}
    else if(op[0]==='delete')o.rt.canonicalRecords.delete(full(op[1],op[2]));
    else if(op[0]==='logical')o.rt.index.set(op[1],op[2]);
  }
  if(discard)o.rt.reject(false);else o.rt.commit();
}
const view=o=>o.rt.canonicalRecords;
const PROBES=['','agent','\0x','nokind\0x','agent\0','agent\0\u{D800}','event\0','event\0'+positionKey(0),'event\0'+'1','genesis\0'+'0'];

test('ROWS: stage-3A canonical members are no logical rows; option-off keeps two per member; stamps, provider and inventory exact',()=>{
  const on=runtime(true),off=runtime(false);
  for(const o of [on,off])for(let i=0;i<300;i++)event(o,[['set','agent','agent:'+i,{id:'agent:'+i,n:i}],['logical','names','n'+i]]);
  assert.equal(off.rt.index.lookup.size,600,'option-off: a canonical and a logical row per event');assert.equal(off.rt.index.order.size,600);
  assert.equal(on.rt.index.lookup.size,300,'stage-3A: only the logical rows');assert.equal(on.rt.index.order.size,300);
  assert.equal(off.rt.canonicalStamps,undefined,'option-off: no stamps (D7)');
  const census=on.rt.canonicalStamps.census();
  assert.deepEqual({rows:census.rows,events:census.events,rowSegments:census.rowSegments,eventSegments:census.eventSegments,allocatedBytes:census.allocatedBytes,workspaceBytes:census.workspaceBytes},{rows:300,events:0,rowSegments:1,eventSegments:0,allocatedBytes:4096*8,workspaceBytes:0});
  assert.equal(view(on).size,300);assert.equal(view(off).size,300);
  assert.deepEqual([...view(on).keys()],[...view(off).keys()]);
  // every member's stamp is the sequence its first binding took: canonical, then logical, alternately.
  for(let i=0;i<300;i++)assert.equal(on.rt.canonicalStamps.rowStamp(on.rt.store.rowOf('agent','agent:'+i)),2*i);
  const shown=[...on.rt.canonicalStamps.privateMemoryBuffers()];assert.equal(shown.length,1);assert.equal(shown[0].byteLength,32768);
  const inventory=on.rt.secondaryAllocationInventory().rows.find(r=>r.owner==='canonicalOrder');
  assert.deepEqual({entries:inventory.entries,indexBytes:inventory.indexBytes},{entries:300,indexBytes:32768});
  assert.equal(off.rt.secondaryAllocationInventory().rows.find(r=>r.owner==='canonicalOrder'),undefined);
  {const a=on.rt.secondaryAllocationInventory().rows,b=off.rt.secondaryAllocationInventory().rows,of=(rows,n)=>rows.find(r=>r.owner===n).entries;
   assert.equal(of(b,'logicalLookup')+of(b,'logicalOrder')-of(a,'logicalLookup')-of(a,'logicalOrder'),600,'indexEntries: a stamp per member instead of a lookup and an order row');}
  done(on);done(off);
});

test('MODEL: seeded canonical membership on stage-3A (batches 4,096, 256, 1) against option-off, every answer and the sequence equal after every event',ctx=>{
  ctx.diagnostic('R10 model seed '+SEED);
  for(const batch of [undefined,256,1]){
    const random=rng(SEED+(batch??0)),pick=a=>a[Math.floor(random()*a.length)];
    const on=runtime(true,batch===undefined?{}:{canonicalOrderBatch:batch}),off=runtime(false);
    const KEYS=Array.from({length:60},(_,i)=>'agent:'+i).concat(['agent:'+'x'.repeat(23)+'A','agent:'+'x'.repeat(23)+'B','agent:\u{1F600}','agent:été']);
    const label=i=>'batch '+(batch??'default')+' seed '+SEED+' event '+i;
    const compare=i=>{
      const a=view(on),b=view(off);
      assert.equal(a.size,b.size,label(i)+' size');
      assert.deepEqual([...a.keys()],[...b.keys()],label(i)+' keys');
      assert.equal(on.rt.index.sequence,off.rt.index.sequence,label(i)+' sequence');
      assert.equal(on.rt.index.lookup.size+b.size,off.rt.index.lookup.size,label(i)+' stage-3A keeps no logical row for a canonical member');
      assert.equal(on.rt.canonicalStamps.size,a.size,label(i)+' stamps census');
      for(const k of [...PROBES,...KEYS.slice(0,8).map(k=>full('agent',k)),full('agent','missing')])assert.deepEqual(outcome(()=>[a.has(k),a.get(k)?.record]),outcome(()=>[b.has(k),b.get(k)?.record]),label(i)+' probe '+JSON.stringify(k));
    };
    for(let i=0;i<220;i++){
      const ops=[],n=1+Math.floor(random()*5),touched=new Set();
      for(let j=0;j<n;j++){const r=random(),k=pick(KEYS);if(touched.has(k))continue;touched.add(k);
        if(r<0.55)ops.push(['set','agent',k,{id:k,v:Math.floor(random()*1000)}]);
        else if(r<0.75){if(view(on).has(full('agent',k)))ops.push(['delete','agent',k]);}
        else ops.push(['logical','ns'+Math.floor(random()*4),'k'+Math.floor(random()*50)]);}
      const discard=random()<0.08;
      const logicalOnly=ops.filter(op=>op[0]==='logical');
      for(const o of [on,off])event(o,discard?logicalOnly:ops,discard);
      compare(i);
      if(random()<0.15){
        // enumeration under mutation: after the second key, delete one member and re-add it (a new first set).
        const run=o=>{const out=[];let n2=0;const del=[...view(o).keys()][0];for(const [k,e] of view(o).entries()){out.push([k,e.record]);if(++n2===2){o.rt.begin();if(del!==undefined&&view(o).has(del)){const at=del.indexOf('\0'),kind=del.slice(0,at),key=del.slice(at+1);view(o).delete(del);view(o).set(full(kind,key),entry(kind,key,{id:key,again:true}));}o.rt.commit();}}return out;};
        assert.deepEqual(run(on),run(off),label(i)+' enumeration under mutation');compare(i);
      }
    }
    done(on);done(off);
  }
});

const HISTORIES=['conformance/v2-g3/histories/budget-v2.json','conformance/v2-regenerated/histories/rich-v2.json','conformance/v2-regenerated/histories/migrated-format1-v2.json','conformance/v2-regenerated/histories/migrated-legacy-v2.json'];
const ROOT=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../../..');
/** A held history file from a conformance event list (as ledger-3b-fix-m9-staging builds budget-v2). */
function historyFile(name){
  const events=JSON.parse(fs.readFileSync(path.join(ROOT,name),'utf8'));let previousHash=null;const file=path.join(temp(),'history.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
function replayed(stage3A,name,watch){
  const l=new OwnerMemoryLedger(stage3A?{stage3A:true}:{}),fd=fs.openSync(historyFile(name),'r');
  const original=EventRecordTable.prototype.append,seen=[];
  if(watch)EventRecordTable.prototype.append=function(e){const k=full('event',e.key),records=this.state.stateRecords,before=[records.has(k),records.size,this.state.events.length];original.call(this,e);seen.push([before,[records.has(k),records.size]]);};
  try{const r=replayHeldWithCombinedOwner(fd,{memoryLedger:l,storeOptions:{tempParent:temp()}});
    const out=r.withRead(()=>{const s=r.state.stateRecords,n=r.state.events.length;return {keys:[...s.keys()],size:s.size,events:n,has:[...Array.from({length:n+1},(_,p)=>s.has(full('event',positionKey(p)))),...PROBES.map(k=>s.has(k))]};});
    out.stamps=stage3A?entityRuntime(r.state).canonicalStamps.census():undefined;out.lookup=entityRuntime(r.state).index.lookup.size;
    r.recordView?.close();return {out,seen};}
  finally{EventRecordTable.prototype.append=original;fs.closeSync(fd);l.close();}
}
test('REPLAY: real format-2 histories (native and migrated prefixes) on both owners: keys, size and has equal; an event record is present from its table append, not at the provisional push',ctx=>{
  for(const file of HISTORIES){
    const on=replayed(true,file,true),off=replayed(false,file,false);
    ctx.diagnostic(file+': '+on.out.events+' events, '+on.out.size+' records');
    assert.ok(on.out.events>0&&on.out.size>on.out.events,file+': the history has events and other records');
    assert.deepEqual({keys:on.out.keys,size:on.out.size,has:on.out.has},{keys:off.out.keys,size:off.out.size,has:off.out.has},file);
    assert.equal(on.out.has[on.out.events],false,'the first event key past the end is absent');
    assert.equal(on.out.stamps.events,on.out.events);assert.equal(on.out.stamps.rows+on.out.stamps.events,on.out.size);
    assert.equal(on.out.lookup+on.out.size,off.out.lookup,file+': stage-3A keeps no logical row for a canonical member');
    assert.equal(on.seen.length,on.out.events,'every event record appended once');
    for(const [[before,size0,pushed],[after,size1]] of on.seen){assert.equal(before,false,'absent before its append (the provisional event is already pushed: '+pushed+')');assert.equal(after,true);assert.equal(size1,size0+1);}
  }
});

test('BLIND-9: one sequence value below exhaustion, a canonical first binding takes it and the next logical insert refuses on both owners; at exhaustion the canonical insert refuses',()=>{
  const runs=[];
  for(const stage3A of [true,false]){
    const o=runtime(stage3A);o.rt.index.sequence=2**53-2;
    o.rt.begin();view(o).set(full('agent','a'),entry('agent','a',{id:'a'}));
    const logical=outcome(()=>o.rt.index.set('names','n1'));
    runs.push({stage3A,logical,sequence:o.rt.index.sequence});
    if(stage3A)assert.equal(o.rt.canonicalStamps.rowStamp(o.rt.store.rowOf('agent','a')),2**53-2,'stage-3A: the canonical member took the last value');
    o.rt.reject(true);o.rt.close();o.l.close();
    const x=runtime(stage3A);x.rt.index.sequence=2**53-1;x.rt.begin();
    const canonical=outcome(()=>view(x).set(full('agent','b'),entry('agent','b',{id:'b'})));
    runs.push({stage3A,canonical});x.rt.reject(true);x.rt.close();x.l.close();
  }
  for(const r of runs){if('logical' in r){assert.ok(r.logical.error?.includes('LOGICAL_INDEX_SEQUENCE_RANGE'),JSON.stringify(r));assert.equal(r.sequence,2**53-1);}else assert.ok(r.canonical.error?.includes('LOGICAL_INDEX_SEQUENCE_RANGE'),JSON.stringify(r));}
  assert.deepEqual(runs.filter(r=>r.stage3A).map(r=>JSON.stringify({...r,stage3A:0})),runs.filter(r=>!r.stage3A).map(r=>JSON.stringify({...r,stage3A:0})),'the same failing operation and refusal on both owners');
});

test('WORKSPACE: an enumeration batch is charged while live and released at its end, return or throw; close drops the stamps',()=>{
  const o=runtime(true,{canonicalOrderBatch:8});
  for(let i=0;i<20;i++)event(o,[['set','agent','agent:'+i,{id:'agent:'+i}]]);
  const s=o.rt.canonicalStamps,it=view(o).keys();
  assert.equal(s.workspaceBytes,0);it.next();assert.equal(s.workspaceBytes,128,'one batch of 8 handles live');
  it.return();assert.equal(s.workspaceBytes,0,'released at return');
  assert.equal([...view(o).keys()].length,20);assert.equal(s.workspaceBytes,0,'released at the end');
  const it2=view(o).keys();it2.next();o.rt.close();assert.throws(()=>it2.next(),{code:'READ_UNAVAILABLE',message:/FACTS_CLOSED/});assert.equal(s.workspaceBytes,0,'released after a throw');
  assert.equal(s.census().closed,true);assert.equal(s.allocatedBytes,0);assert.deepEqual([...s.privateMemoryBuffers()],[]);
  o.l.close();
});
