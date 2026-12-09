// MEM-01 3C-2, RULINGS-07 F1 (a seeded randomized model test per new trusted-memory structure, the event-record memo among
// them, against the unmodified head class, checked after every operation; a standing gate with the seed in the receipt) and
// 3B-NOTES-02 (2026-11-20T23:35Z, c16 Q4: owed to 3C, and registered in model-tests-3b-r17-standing.test.mjs).
// The oracle: EventRecordTable exactly as at 873f1319 (test/support/3c2-parent/event-record-table.ts) over the events an
// independent head reader (its own cache, no memo) reads back from a first owner's held file, and the head store branch's
// decode of each record (canonical text, parsed). The structure under test: a second owner on the same file with a small
// event cache (2 to 8 entries; one line over the 2 MiB byte cap, never cached), so the memo meets eviction often.
//  REPLAY   during the second owner's replay, at random commits: table and store reads of earlier positions and of the
//           provisional one, each equal to the oracle; a provisional read is never a hit; bindings never exceed cache entries.
//  AFTER    random scopes of random operations: table reads, store reads, plain event reads (LRU touches and evicting cold
//           loads), trims, store iteration with table reads between its yields and changes to what it yields, changes to
//           earlier store decodes. After every operation: each value equals the oracle (frozen fresh table output, mutable
//           fresh store decode in the head's field order) and the memo's counters, its entries and the cache's entries equal
//           an LRU model of PSEUDOCODE-06 C3's rule (a binding on a committed cached entry, admitted after a full check, the
//           store's snapshot after its own first use, both dying with the entry).
// The seed is drawn (or read from IRONTRELLIS_TEST_3C2_MEMO_SEED), printed as a TAP diagnostic, and carried by every failure
// message. Contrast (the parent 873f1319, this file copied into a parent copy): no memo counters, so the model fails at its
// first counter comparison.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {randomInt} from 'node:crypto';
import {canonicalRecordText,eventRecord,leafOf} from '../src/state-records.ts';
import {jsonParseWithBigints,wireAmounts} from '../src/canonical.ts';
import {eventHash} from '../src/hash.ts';
import {parseLine} from '../src/store.ts';
import {AuthenticatedEventReader,FORMAT2} from '../src/s1/foundation.ts';
import {EventRecordTable} from '../src/canonical-record-backing.ts';
import {HeldEventBacking} from '../src/held-event-backing.ts';
import {entityRuntime} from '../src/entity-runtime.ts';
import {EventRecordTable as HeadEventRecordTable} from './support/3c2-parent/event-record-table.ts';
import {fixture,paddedFile,open,memo,positionKey} from './support/held-3c-2.mjs';

const SEED=process.env.IRONTRELLIS_TEST_3C2_MEMO_SEED!==undefined?Number(process.env.IRONTRELLIS_TEST_3C2_MEMO_SEED):randomInt(1,2**31);
const RUNS=4,SCOPES=6,BYTES=2_097_152,BIG=150;
const mulberry=a=>()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
/** The oracle: the head class over an independent head reader's events, and the head store branch's decode. */
function oracleOf(file){
  const o=open(file);
  try{
    const table=o.backing.table,n=table.length,size=fs.fstatSync(o.fd).size;
    const reader=new AuthenticatedEventReader(o.fd,table,FORMAT2,parseLine,size,1024);
    const events=Array.from({length:n},(_,p)=>reader.get(p)),hashes=Array.from({length:n},(_,p)=>table.get(p).recordHash);
    const leaves=Array.from({length:n},(_,p)=>Buffer.from(table.get(p).eventLeaf.slice(2),'hex'));
    const head=new HeadEventRecordTable({events,eventHistoryHashes:hashes},{stage(){},leaf:p=>leaves[p]});
    for(let p=0;p<n;p++){const record=wireAmounts(eventRecord(events[p],p,eventHash(events[p]),hashes[p]));head.append({kind:'event',key:positionKey(p),record,leaf:leafOf('event',positionKey(p),record)});}
    const records=events.map((_,p)=>head.record(p)),stores=records.map(r=>jsonParseWithBigints(canonicalRecordText(r)));
    return {n,events,records,stores};
  }finally{o.close();}
}
const counts=backing=>{const m=memo(backing);return {hits:m.hits,firstUses:m.firstUses,storeHits:m.storeHits,storeFirstUses:m.storeFirstUses,entries:m.entries,cached:backing.metrics().cachedEvents};};

test('F1 event-record memo: seeded model of the memo on the held reader\'s cache entries against the head EventRecordTable (873f1319) and the head store decode, after every operation, during the replay and after it',t=>{
  const seed=SEED,events=fixture('budget-set-v2'),file=paddedFile(events,new Map([[BIG,BYTES+1]])),oracle=oracleOf(file);
  t.diagnostic('3C-2 F1 event-record memo seed='+seed+' (replay with IRONTRELLIS_TEST_3C2_MEMO_SEED='+seed+')');
  const TABLE_APPEND=EventRecordTable.prototype.append,COMMIT=HeldEventBacking.prototype.commit;
  const summary=[];
  for(let run=0;run<RUNS;run++){
    const rand=mulberry(seed*RUNS+run),int=n=>Math.floor(rand()*n),cap=2+int(7),where=(step,op)=>'seed '+seed+' run '+run+' cap '+cap+' step '+step+' op '+JSON.stringify(op);
    const pick=()=>rand()<0.7?[4,5,6,7,BIG][int(5)]:int(oracle.n);
    const lastTable=new Map(),lastStore=new Map();
    const checkRecord=(p,value,label)=>{
      assert.deepStrictEqual(value,oracle.records[p],label+': the table output equals the head class\'s');
      assert.deepEqual(Object.keys(value),Object.keys(oracle.records[p]),label+': field order');
      assert.ok(Object.isFrozen(value),label+': frozen');assert.notEqual(value,lastTable.get(p),label+': a fresh object');lastTable.set(p,value);
    };
    const checkStore=(p,value,label)=>{
      assert.deepStrictEqual(value,oracle.stores[p],label+': the store decode equals the head store branch\'s');
      assert.equal(JSON.stringify(value),JSON.stringify(oracle.stores[p]),label+': field order');
      assert.ok(!Object.isFrozen(value),label+': mutable');assert.notEqual(value,lastStore.get(p),label+': a fresh object');lastStore.set(p,value);
    };
    // ---- REPLAY: random reads at random commits of the second owner ----
    let table,replaySteps=0,replayProvisional=0;
    EventRecordTable.prototype.append=function(...args){table=this;return TABLE_APPEND.apply(this,args);};
    HeldEventBacking.prototype.commit=function(...args){
      if(table!==undefined&&rand()<0.25){
        const k=table.length-1,store=entityRuntime(table.state).store;
        for(let i=1+int(3);i>0;i--){
          const q=rand()<0.3?k:int(k+1),kind=rand()<0.5?'record':'store',op={phase:'replay',kind,q,provisional:q===k},label=where(replaySteps++,op);
          const before=counts(this);assert.equal(typeof before.hits,'number',label+': the memo counters exist');
          if(kind==='record')checkRecord(q,table.record(q),label);else checkStore(q,store.get('event',positionKey(q)),label);
          const after=counts(this);
          if(q===k){replayProvisional++;assert.equal(after.hits,before.hits,label+': a provisional read is never a hit');assert.equal(after.storeHits,before.storeHits,label);assert.equal(after.entries,before.entries,label+': nothing admitted');}
          assert.ok(after.entries<=after.cached,label+': bindings only on cached entries');
        }
      }
      return COMMIT.apply(this,args);
    };
    let o;try{o=open(file,{storeOptions:{eventCacheEntries:cap}});}finally{EventRecordTable.prototype.append=TABLE_APPEND;HeldEventBacking.prototype.commit=COMMIT;}
    // ---- AFTER: scopes of random operations against the LRU model ----
    let step=0,ops=0;
    try{
      const base=counts(o.backing),model={hits:0,firstUses:0,storeHits:0,storeFirstUses:0};
      assert.equal(typeof base.hits,'number','seed '+seed+': the memo counters exist');
      for(let scope=0;scope<SCOPES;scope++){
        const cache=new Map();
        o.read(()=>{
          assert.equal(o.backing.metrics().cachedEvents,0,where(step,{scope})+': each read starts with an empty cache');
          const access=p=>{if(cache.has(p)){const e=cache.get(p);cache.delete(p);cache.set(p,e);return;}if(p===BIG)return;while(cache.size>=cap)cache.delete(cache.keys().next().value);cache.set(p,{table:false,store:false});};
          const tableModel=p=>{access(p);const e=cache.get(p);if(e?.table){model.hits++;return true;}model.firstUses++;if(e!==undefined){e.table=true;e.store=false;}return false;};
          const storeModel=p=>{const hit=tableModel(p),e=cache.get(p);if(hit&&e.store){model.storeHits++;return;}model.storeFirstUses++;if(e!==undefined)e.store=true;};
          const verify=(label)=>{const now=counts(o.backing),bound=[...cache.values()].filter(e=>e.table).length;
            assert.deepEqual({hits:now.hits-base.hits,firstUses:now.firstUses-base.firstUses,storeHits:now.storeHits-base.storeHits,storeFirstUses:now.storeFirstUses-base.storeFirstUses,entries:now.entries,cached:now.cached},{...model,entries:bound,cached:cache.size},label+': counters, bindings and cache entries as the model');};
          let lastDecode;
          for(let i=20+int(120);i>0;i--){
            const r=rand(),p=pick(),op=r<0.3?{kind:'record',p}:r<0.6?{kind:'store',p}:r<0.75?{kind:'read',p}:r<0.78?{kind:'trim'}:r<0.85?{kind:'iterate',m:1+int(8)}:{kind:'change',p};
            const label=where(step++,op);ops++;
            if(op.kind==='record'){tableModel(p);checkRecord(p,o.record(p),label);}
            else if(op.kind==='store'){storeModel(p);const v=o.storeGet(p);checkStore(p,v,label);lastDecode=v;}
            else if(op.kind==='read'){access(p);assert.deepStrictEqual(o.backing.get(p),oracle.events[p],label+': the event');}
            else if(op.kind==='trim'){o.backing.trimReadCache();cache.clear();}
            else if(op.kind==='iterate'){
              let seen=0;
              for(const entry of o.store.entries()){
                if(entry.kind!=='event')continue;const q=Number(entry.key);
                assert.equal(q,seen,label+': events in position order');storeModel(q);checkStore(q,entry.record,label+' yield '+q);
                entry.record.type='CHANGED';delete entry.record.eventId;
                if(rand()<0.5){const x=pick();tableModel(x);checkRecord(x,o.record(x),label+' table read '+x+' between yields');}
                verify(label+' yield '+q);if(++seen>=op.m)break;
              }
            }
            else if(lastDecode!==undefined){lastDecode.position=-1;lastDecode.recordHash='0x';delete lastDecode.type;}
            verify(label);
          }
        });
      }
      const m=memo(o.backing);summary.push({run,cap,replaySteps,replayProvisional,ops,hits:m.hits,firstUses:m.firstUses,storeHits:m.storeHits,storeFirstUses:m.storeFirstUses});
    }finally{o.close();}
    assert.deepEqual([memo(o.backing).entries,memo(o.backing).bytes],[0,0],'seed '+seed+' run '+run+': close drops every binding');
  }
  t.diagnostic('3C-2 F1 seed='+seed+' runs '+JSON.stringify(summary));
});
