// MEM-01 3B (3B-R04; RULINGS-07 F1: a seeded model per trusted-memory structure) Builder (Claude), 20 Nov 2026. The counter
// table (CounterTier) at its product size (4,096 names) over a source-intent index that holds its rows in the owner's
// resident arena at the default size (no seam), against the file-backed head class every option-off ledger keeps
// (LogicalCounts) as the twin. The counter-3b-r04-tier rows pin the table over its physical index; this one runs it over
// a resident index, with more names than the table holds, so entries are evicted and dirty values are written at their
// eviction (deferred writes), besides the settles.
//  MODEL  a random program (seed printed; IRONTRELLIS_TEST_R04_SEED replays one) over 6,000 names: set (insert and update),
//         get, delete, size, two settles and two iterations (which settle first), all after
//         the first 20,000 steps, so dirty values live long enough to be evicted; each iteration changes the table after
//         its third entry, each answer equal to the twin's
//         at every step; at the end the index's own entries equal the twin's in order. The table evicted, wrote dirty
//         values at eviction, and its index held resident rows (no spill: the default arena is not full).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {LogicalCounts,CounterTier,COUNTER_ROWS} from '../src/counter-tier.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
// the default arena: no resident size seam (dense audit only when asked)
setLedgerSeamsForTests(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:undefined);

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'counter-3b-r04-model-'))));fs.chmodSync(d,0o700);return d;};
const outcome=fn=>{try{return {value:fn()};}catch(e){return {error:e?.message??String(e)};}};
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const SEED=Number(process.env.IRONTRELLIS_TEST_R04_SEED??Math.floor(Math.random()*2**31));

test('MODEL: the counter table at its product size over a resident index (default arena), 6,000 names, 30,000 steps, against LogicalCounts: every answer equal; evictions with deferred writes',ctx=>{
  ctx.diagnostic('R04 model seed '+SEED);
  const random=rng(SEED),names=Array.from({length:6000},(_,i)=>'ns:'+i+':'+'n'.repeat(i%23)),pick=()=>names[Math.floor(random()*names.length)];
  const l=new OwnerMemoryLedger({stage3A:true}),hl=new OwnerMemoryLedger();
  const tier=new CounterTier(temp(),l),twin=new LogicalCounts(temp(),hl);
  // writes the table makes from an eviction (a dirty value written as its entry leaves)
  let evictionWrites=0;const set=tier.backing.set.bind(tier.backing);
  tier.backing.set=function(name,value){const limit=Error.stackTraceLimit;Error.stackTraceLimit=50;try{if(/#evictOldest/.test(Error().stack))evictionWrites++;}finally{Error.stackTraceLimit=limit;}return set(name,value);};
  const step=(i,fn)=>assert.deepEqual(outcome(()=>fn(tier)),outcome(()=>fn(twin)),'seed '+SEED+' op '+i);
  for(let i=0;i<30000;i++){
    const r=random(),n=pick(),v=Math.floor(random()*1000);
    if(i===25000||i===29000){tier.settle();step(i,m=>m.get(n));continue;}
    if(i===20000||i===27000){const n2=pick(),v2=Math.floor(random()*1000);step(i,m=>{const out=[];let k=0;for(const e of m){out.push(e);if(++k===3){m.set(n,v);m.delete(n2);m.set(n2,v2);}if(k===40)break;}return out;});continue;}
    if(r<0.40)step(i,m=>{m.set(n,v);return m.get(n);});
    else if(r<0.72)step(i,m=>m.get(n));
    else if(r<0.84)step(i,m=>m.delete(n));
    else if(r<0.90)step(i,m=>m.size);
    else step(i,m=>{m.set(n,(m.get(n)??0)+1);return m.get(n);});
  }
  const c=tier.census(),rc=tier.backing.residentCensus();
  ctx.diagnostic('table '+JSON.stringify(c)+' eviction writes '+evictionWrites+' index resident '+JSON.stringify(rc));
  assert.ok(c.evictions>0&&evictionWrites>0&&c.settledRows>0,'evicted entries, dirty values written at eviction and at settles');
  assert.ok(c.entries<=COUNTER_ROWS&&twin.size>COUNTER_ROWS,'more names than the table holds');
  assert.ok(rc!==undefined&&rc.rows>0&&rc.spilledPages===0,'the index held its rows in the resident arena (default size, no spill)');
  tier.settle();
  assert.deepEqual([...tier.backing.entries()],[...twin.backing.entries()],'the index holds the twin\'s names, values and order');
  assert.deepEqual([...tier],[...twin]);
  tier.close();twin.close();l.close();hl.close();
});
