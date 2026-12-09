// MEM-01 Stage 3A, blind delta review 3A-02 finding 9 (Medium; Coordinator RULINGS-10), Builder's coding agent. The event-level
// model test ran LogicalIndex.keys() on both sides, so a defect in the live namespace iterator passed it (the reviewer's
// mutant that ends the iterator at a mutation passed all five rows). Here an independent oracle gives the expected
// sequence of a live keys() iterator: the iterator yields, in first-set order, every key present now whose first-set
// sequence is above the last one it yielded (a removed and re-added key moves to the tail; a discard restores the
// committed set). Seeded events through a stage-3A runtime: sets and deletes with a live iterator advanced across every
// mutation, spills (oversized keys) and their retirement at commit or discard, row reuse after committed deletes and a
// compaction. The restart mutant is the red control (run in a copy: 'if (restart) continue;' -> 'if (restart) return;').
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {PENDING_UNITS} from '../src/pending-logical-map.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-delta-oracle-')));
const rng=seed=>()=>{seed|=0;seed=seed+0x6d2b79f5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;};
/** The oracle: committed and present maps key -> first-set sequence, one counter, iterators by last yielded sequence. */
class Oracle{
  committed=new Map();present=new Map();seq=0;
  begin(){this.present=new Map(this.committed);}
  set(k){if(!this.present.has(k))this.present.set(k,this.seq++);}
  delete(k){this.present.delete(k);}
  commit(){this.committed=new Map(this.present);}
  discard(){this.present=new Map(this.committed);}
  /** A finished iterator stays finished (an iterator protocol rule, as for any generator). */
  iterator(){const o=this;let last=-1,finished=false;return {next(){if(finished)return {done:true,value:undefined};let best;for(const [k,s] of o.present)if(s>last&&(best===undefined||s<best[1]))best=[k,s];if(best===undefined){finished=true;return {done:true,value:undefined};}last=best[1];return {done:false,value:best[0]};}};}
}
for(const seed of [0x3a19a1,0x3a19b2,0x3a19c3])
test(`delta finding 9, seed 0x${seed.toString(16)}: a live keys() iterator matches the independent oracle across mutation, spill, retirement, discard and row reuse`,()=>{
  const r=rng(seed),l=new OwnerMemoryLedger({stage3A:true}),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});
  const rt=entityRuntime(s),o=new Oracle(),pool=Array.from({length:16},(_,i)=>'k'+i);let spills=0,checks=0;
  for(let event=0;event<40;event++){
    rt.begin();o.begin();let real,model;
    const step=label=>{const a=real.next(),b=model.next();checks++;assert.deepEqual({done:a.done,value:a.done?undefined:a.value},{done:b.done,value:b.done?undefined:b.value},label);};
    // Seed the namespace first so the live iterator has keys to walk across the event's mutations.
    for(let i=0;i<3;i++){const k='seed'+event+'-'+i;rt.index.set('ns',k);o.set(k);}
    real=rt.index.keys('ns');model=o.iterator();step('event '+event+' first');
    const ops=2+Math.floor(r()*8);
    for(let i=0;i<ops;i++){
      const x=r(),k=pool[Math.floor(r()*pool.length)];
      if(x<0.5){rt.index.set('ns',k);o.set(k);}
      else if(x<0.85){rt.index.delete('ns',k);o.delete(k);}
      else{const big='S'+event+'-'+i+'-'+'z'.repeat(PENDING_UNITS);rt.index.set('ns',big);o.set(big);if(rt.index.pending.installed!==undefined)spills++;}
      step('event '+event+' op '+i);
    }
    if(r()<0.7){rt.commit();o.commit();}else{rt.reject(false);o.discard();}
    step('event '+event+' after the event ended');
    for(let more=0;more<3;more++)step('event '+event+' drain');
    if(r()<0.25)rt.compactMetadata();
  }
  assert.ok(spills>0,'spills happened');assert.ok(rt.index.metrics().compactionAttempts>0,'a compaction ran');assert.ok(checks>200);
  rt.close();l.close();
});
