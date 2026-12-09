// MEM-01 Stage 3A, fix M12 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). Fable F1; 3A note R16; TESTS-06
// differential contract (an independent oracle and reason-specific contrasts). The earlier model test copied the base
// wrapper but ran the changed SourceIntentIndex on both sides and drove raw map operations only. Here:
// 1. Map level: the same seeded operations run against the aa004ae PendingLogicalRows over the aa004ae SourceIntentIndex
//    (vendored unchanged in test/support/aa004ae) and the 3A PendingLogicalMap, with replacement, delete and re-add, rows
//    and units past both bounds (spill), clear (retirement) and reuse after it; after every operation the observable
//    results agree (size, has, get, values in order).
// 2. Event level: the same seeded events run against a stage-3A runtime (PendingLogicalMap) and an option-off runtime
//    (the pre-3A rows class, ruling D7): set and delete through LogicalIndex, a live LogicalIndex.keys() iterator advanced
//    across spill, retirement and commit, real commit (EntityRuntime.commit) and discard (reject), compaction and row
//    reuse between events, and a command-level partial failure (a commit that fails after part of its inserts): both
//    refuse with the same error and stop. After every step the committed and pending views agree.
// Planted-fault contrasts (run in copies): replacement moved to the tail, a spill that drops its last row, a retirement
// that keeps the rows, a spill read that skips its first row: each fails here at the affected observable result.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {PendingLogicalMap,PENDING_ROWS,PENDING_UNITS} from '../src/pending-logical-map.ts';
import {PendingLogicalRows as BaseRows} from './support/aa004ae/pending-logical-rows.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_ORACLEWF = process.platform === "win32" && "the frozen work-file copy used as the oracle (test/support/fcab393, aa004ae) predates Windows work files and refuses there";

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-m12-')));
/** Mulberry32: the seed is printed in the test name (the receipt). */
const rng=seed=>()=>{seed|=0;seed=seed+0x6d2b79f5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;};
const view=m=>({size:m.size,values:[...m.values()].map(r=>JSON.stringify(r))});

for(const seed of [0x3a12f1,0x3a13f1,0x3a12a1])
test(`M12 map level, seed 0x${seed.toString(16)}: aa004ae PendingLogicalRows (aa004ae SourceIntentIndex) and the 3A map agree after every operation, through spill, retirement and reuse`,{ skip: WIN_SKIP_ORACLEWF }, ()=>{
  const r=rng(seed),base=new BaseRows(temp(),new OwnerMemoryLedger()),map=new PendingLogicalMap(temp(),new OwnerMemoryLedger({stage3A:true}));
  const pool=Array.from({length:40},(_,i)=>'k'+i);let sequence=0,spills=0;
  const rowOf=(k,present)=>({name:'ns',key:k,present,wasPresent:r()<0.5,sequence:present?sequence++:-1});
  const check=label=>{const a=view(base),b=view(map);assert.deepEqual(b,a,label);for(const k of pool){assert.equal(map.has(k),base.has(k),label+' has '+k);assert.deepEqual(map.get(k),base.get(k),label+' get '+k);}};
  for(let step=0;step<260;step++){
    const x=r(),k=pool[Math.floor(r()*pool.length)];
    if(x<0.45){const row=rowOf(k,r()<0.8);base.set(k,row);map.set(k,row);}
    else if(x<0.65){assert.equal(map.delete(k),base.delete(k),'delete '+k);}
    else if(x<0.70){const big='B'+step+'-'+'x'.repeat(PENDING_UNITS/2);const row={...rowOf(big,true),key:big};base.set(big,row);map.set(big,row);}
    else if(x<0.73){for(let i=0;i<PENDING_ROWS/8;i++){const kk='m'+step+'-'+i,row=rowOf(kk,true);base.set(kk,row);map.set(kk,row);}}
    else if(x<0.78){base.clear();map.clear();}
    if(map.installed!==undefined)spills++;
    check('seed 0x'+seed.toString(16)+' step '+step);
  }
  assert.ok(map.spills>0&&map.retirements>0,'the run spilled and retired ('+map.spills+', '+map.retirements+')');
  base.close();map.close();
});

/** Two runtimes over fresh FORMAT2 states: stage-3A (the pending map) and option off (the pre-3A rows class, D7). */
function pair(){const make=stage3A=>{const l=new OwnerMemoryLedger(stage3A?{stage3A:true}:{}),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp()});return {l,rt:entityRuntime(s)};};return [make(true),make(false)];}
const NAMES=['a','b'];
const snapshotOf=(rt,keys)=>({sizes:NAMES.map(n=>rt.index.size(n)),has:NAMES.flatMap(n=>keys.map(k=>rt.index.has(n,k))),keys:NAMES.map(n=>[...rt.index.keys(n)])});
for(const seed of [0x3a12f1,0x3a13f1])
test(`M12 event level, seed 0x${seed.toString(16)}: a stage-3A and an option-off runtime agree after every step: commit, discard, spill, retirement, live keys() iteration, compaction, row reuse, then a partial commit failure`,()=>{
  const r=rng(seed),[A,B]=pair(),pool=Array.from({length:24},(_,i)=>'k'+i);let spilled=0;
  const both=f=>{let ea,eb,va,vb;try{va=f(A.rt);}catch(e){ea=e;}try{vb=f(B.rt);}catch(e){eb=e;}assert.equal(ea?.message,eb?.message,'same refusal');if(ea)throw ea;assert.deepEqual(va,vb);return va;};
  const agree=label=>assert.deepEqual(snapshotOf(A.rt,pool),snapshotOf(B.rt,pool),label);
  for(let event=0;event<30;event++){
    both(rt=>{rt.begin();});
    const iterA=A.rt.index.keys('a'),iterB=B.rt.index.keys('a'),yieldsA=[],yieldsB=[];
    const advance=()=>{const x=iterA.next(),y=iterB.next();assert.deepEqual(x,y,'event '+event+': the live keys() iterators agree');if(!x.done){yieldsA.push(x.value);yieldsB.push(y.value);}};
    const ops=3+Math.floor(r()*10);
    for(let i=0;i<ops;i++){
      const x=r(),n=NAMES[Math.floor(r()*2)],k=pool[Math.floor(r()*pool.length)];
      if(x<0.55)both(rt=>{rt.index.set(n,k);});else if(x<0.85)both(rt=>rt.index.delete(n,k));
      else{const big='S'+event+'-'+i+'-'+'y'.repeat(PENDING_UNITS);both(rt=>{rt.index.set(n,big);});rt3(A).installed!==undefined&&spilled++;}
      advance();agree('event '+event+' op '+i);
    }
    if(r()<0.7)both(rt=>{rt.commit();});else both(rt=>{rt.reject(false);});
    advance();agree('event '+event+' end');
    if(r()<0.3)both(rt=>{rt.index.compact();});
    agree('event '+event+' after compaction');
  }
  assert.ok(spilled>0,'the run spilled');
  assert.ok(A.rt.index.metrics().compactions>0||A.rt.index.metrics().compactionAttempts>0,'a compaction ran');
  // Command-level partial failure: the second committed insert fails in both; the shared apply wrapper's fatal reject follows.
  // Review 3A-02 finding 9 (D40 change): the stage-3A ledger is latched first, so the failure must close it FAILED (it ended
  // unlatched, expecting INELIGIBLE). The signed-command twin is in the gateway's snapshot-3a-delta-partial-commit test.
  A.l.latchSealEligibility();
  both(rt=>{rt.begin();});for(const k of ['p1','p2','p3'])both(rt=>{rt.index.set('a',k);});
  for(const {rt} of [A,B]){const put=rt.index.putCommitted.bind(rt.index);let n=0;rt.index.putCommitted=(...a)=>{if(++n===2)throw new Error('PARTIAL_COMMIT');return put(...a);};}
  assert.throws(()=>both(rt=>{try{rt.commit();}catch(e){rt.reject();throw e;}}),e=>e instanceof Error&&e.message==='PARTIAL_COMMIT');
  for(const {rt} of [A,B]){assert.equal(rt.stopped,true);assert.throws(()=>rt.begin(),e=>e.message==='ENTITY_EVENT_PHASE');}
  A.rt.close();B.rt.close();assert.equal(A.l.closeOutcome().disposition,'FAILED');
});
const rt3=side=>side.rt.index.pending;
