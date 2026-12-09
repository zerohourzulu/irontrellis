// MEM-01 3C-2, the event-record memo (PSEUDOCODE-06 C3 second half; READINESS-01 3C-2; TESTS-06 C6; the Coordinator's
// conditions 20261122T122144Z): on the eligible route a record is memoized per committed position on the run's one reader's
// cache entry, only after a full record computation whose leaf check passed; the table path returns fresh frozen copies and
// the store path fresh mutable ones; the store's first use of a position does its own leaf check; eviction, a trim and close
// drop the memo; a provisional, an uncached (oversized) or a refused position is never memoized. The memo's counters are the
// held backing's metrics (recordMemoHits / recordMemoFirstUses for the table path, recordMemoStoreHits /
// recordMemoStoreFirstUses for the store path, recordMemoEntries and its charged bytes).
// Contrast (the parent 873f1319, this file copied into a parent copy): no memo, so every row fails on the memo's counters
// (undefined), the first assertion that names them.
import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {canonicalRecordText} from '../src/state-records.ts';
import {jsonParseWithBigints} from '../src/canonical.ts';
import {EventRecordTable} from '../src/canonical-record-backing.ts';
import {HeldEventBacking} from '../src/held-event-backing.ts';
import {entityRuntime} from '../src/entity-runtime.ts';
import {fixture,historyFile,paddedFile,open,memo,outcome,flipLeaf,positionKey} from './support/held-3c-2.mjs';

const BYTES=2_097_152,ENTRY_BYTES=1024;
const WF={name:'RecordStoreError',code:'READ_UNAVAILABLE',message:'WORK_FILE_MISMATCH',reason:'WORK_FILE_MISMATCH',position:undefined};
const budget=()=>historyFile(fixture('budget-set-v2'));
const delta=(before,after)=>Object.fromEntries(Object.keys(after).map(k=>[k,after[k]-before[k]]));
/** The memo's counters exist (a number each): the first thing every row asserts. */
const counters=backing=>{const m=memo(backing);for(const [k,v] of Object.entries(m))assert.equal(typeof v,'number','the memo counter '+k+' exists');return m;};
// ---- the held descriptor's identity, faulted by the test (a changed ctime on one fstat), through node:fs's own exports ----
const realFstat=fs.fstatSync;let heldFd,ctimeFault=false;
fs.fstatSync=function(fd,options){
  if(ctimeFault&&fd===heldFd){ctimeFault=false;const s=realFstat.call(this,fd,options);return new Proxy(s,{get(t,k){if(k==='ctimeNs')return t.ctimeNs+1n;const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;}});}
  return realFstat.call(this,fd,options);
};
syncBuiltinESMExports();
const LEAF=EventRecordTable.prototype.leaf;let leafHook;
EventRecordTable.prototype.leaf=function(p){return leafHook?leafHook.call(this,LEAF,p):LEAF.call(this,p);};
const COMMIT=HeldEventBacking.prototype.commit;let commitHook;
HeldEventBacking.prototype.commit=function(...args){return commitHook?commitHook.call(this,COMMIT,args):COMMIT.apply(this,args);};
after(()=>{fs.fstatSync=realFstat;syncBuiltinESMExports();EventRecordTable.prototype.leaf=LEAF;HeldEventBacking.prototype.commit=COMMIT;});
const reset=()=>{ctimeFault=false;leafHook=undefined;commitHook=undefined;};

test('C6 fresh objects on both paths: the table gives a fresh frozen equivalent on a hit, the store a fresh mutable one; a change to a store decode or to a table output never reaches a later answer',()=>{
  reset();const o=open(budget());
  try{o.read(()=>{
    const m0=counters(o.backing),p=37;
    const a=o.record(p),b=o.record(p);
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:1,firstUses:1,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES},'one first use (admitted), then one table hit');
    assert.notEqual(a,b,'a hit is a fresh object');assert.ok(Object.isFrozen(a)&&Object.isFrozen(b),'both frozen');assert.deepEqual(b,a);
    assert.deepEqual(Object.keys(b),Object.keys(a),'the same fields in the same order');
    assert.throws(()=>{'use strict';a.type='X';},TypeError,'the table output is immutable');
    const head=jsonParseWithBigints(canonicalRecordText(a));
    const s1=o.storeGet(p),s2=o.storeGet(p);
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:3,firstUses:1,storeHits:1,storeFirstUses:1,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES},'the store: its first use (on a table hit), then a store hit');
    assert.notEqual(s1,s2);assert.ok(!Object.isFrozen(s1)&&!Object.isFrozen(s2),'store decodes are mutable');
    assert.deepEqual(s1,head);assert.deepEqual(s2,head);assert.equal(JSON.stringify(s2),JSON.stringify(head),'the head decode: the same fields in the same order');
    assert.equal(Object.getPrototypeOf(s2),Object.prototype);
    s1.type='CHANGED';delete s1.eventId;s1.extra=1;s2.position=-1;
    const s3=o.storeGet(p),c=o.record(p);
    assert.equal(JSON.stringify(s3),JSON.stringify(head),'a change to an earlier decode does not reach the next one');
    assert.deepEqual(c,a,'nor the table output');assert.notEqual(s3,s1);assert.notEqual(s3,s2);
  });}finally{o.close();}
});

test('C6 the first store use does its own leaf check, even on a table hit: two leaf reads (the table\'s and the store\'s own), then one on a store hit; a failing store-side check refuses with the store\'s WORK_FILE_MISMATCH and keeps no snapshot',()=>{
  reset();const o=open(budget());
  try{o.read(()=>{
    const m0=counters(o.backing),p=40;let leafReads=0;
    o.record(p);o.record(p);
    leafHook=function(original,q){if(q===p)leafReads++;return original.call(this,q);};
    o.storeGet(p);assert.equal(leafReads,2,'the store\'s first use: the table path\'s leaf read and the store\'s own');
    leafReads=0;o.storeGet(p);assert.equal(leafReads,1,'a store hit: the table path\'s leaf read only');
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:3,firstUses:1,storeHits:1,storeFirstUses:1,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES});
    // a second position: the table memo is warm, the store's own leaf read (its second leaf read) gives another leaf
    const q=41;leafHook=undefined;o.record(q);o.record(q);
    let n=0;
    leafHook=function(original,x){
      const leaf=original.call(this,x);
      // leaf() returns a fresh dedicated copy. Corrupt its contents, preserving its backing identity.
      if(x===q && ++n===2)leaf[0]^=1;
      return leaf;
    };
    const m1=memo(o.backing);
    assert.deepEqual(outcome(()=>o.storeGet(q)),{error:WF},'the store\'s own check refuses');
    assert.deepEqual(delta(m1,memo(o.backing)),{hits:1,firstUses:0,storeHits:0,storeFirstUses:1,entries:0,bytes:0,bytesPeak:0},'a table hit, then the store\'s first use, refused: no snapshot kept');
    leafHook=undefined;const m2=memo(o.backing);o.storeGet(q);o.storeGet(q);
    assert.deepEqual(delta(m2,memo(o.backing)),{hits:2,firstUses:0,storeHits:1,storeFirstUses:1,entries:0,bytes:0,bytesPeak:0},'the next store use is again a first use (its own check), then a hit');
  });}finally{o.close();}
});

test('C6 a changed source on a warm record-only lookup: HISTORY_CONFLICT with no position, kept as the saved failure; the refused call is no hit',()=>{
  reset();const o=open(budget(),{onFd:fd=>{heldFd=fd;}});const p=50;let m0,m1;
  try{
    counters(o.backing);
    const result=outcome(()=>o.read(()=>{
      m0=memo(o.backing);o.record(p);o.record(p);m1=memo(o.backing);
      ctimeFault=true;const first=outcome(()=>o.record(p)),again=outcome(()=>o.record(p));
      return {first,again};
    }));
    const HC={name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',reason:'CHANGED_DURING_RUN',position:undefined};
    assert.deepEqual(result,{error:HC},'the read ends with the saved failure');
    assert.deepEqual(delta(m0,m1),{hits:1,firstUses:1,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES},'warm: one first use, one hit');
    const m2=memo(o.backing);assert.equal(m2.hits,m1.hits,'the refused lookups are not hits');assert.equal(m2.firstUses,m1.firstUses,'nor first uses: refused before the memo');
  }finally{o.close();}
});

test('C6 a warm entry whose actual leaf changes: the hit is refused at the table\'s leaf check (WORK_FILE_MISMATCH), the binding is dropped, and after the leaf is restored the position is checked again before it is a hit',()=>{
  reset();const o=open(budget());const p=60;
  try{o.read(()=>{
    const m0=counters(o.backing);o.record(p);o.record(p);o.storeGet(p);
    const restore=flipLeaf(o.backing.table,p),m1=memo(o.backing);
    assert.deepEqual(outcome(()=>o.record(p)),{error:WF},'table path');
    assert.deepEqual(outcome(()=>o.storeGet(p)),{error:WF},'store path: the same check refuses first');
    assert.deepEqual(delta(m1,memo(o.backing)),{hits:0,firstUses:2,storeHits:0,storeFirstUses:0,entries:-1,bytes:-ENTRY_BYTES,bytesPeak:0},'no hit; the binding dropped');
    restore();const m2=memo(o.backing);
    o.record(p);o.record(p);
    assert.deepEqual(delta(m2,memo(o.backing)),{hits:1,firstUses:1,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:0},'rechecked, admitted again, then a hit');
    assert.ok(m0.entries===0);
  });}finally{o.close();}
});

test('C6 eviction and trim drop the memo: an evicted or trimmed position loads cold and is a first use again; the hit counter stays until it is rechecked',()=>{
  reset();const o=open(budget(),{storeOptions:{eventCacheEntries:2}});const p=70;
  try{o.read(()=>{
    const m0=counters(o.backing);o.record(p);o.record(p);
    const cold0=o.backing.metrics().eventRereads;o.backing.get(71);o.backing.get(72);
    assert.equal(memo(o.backing).entries,0,'two other cold loads evict p from a two-entry cache, and its memo with it');
    o.record(p);assert.equal(o.backing.metrics().eventRereads,cold0+3,'p loads cold again');
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:1,firstUses:2,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES},'a first use again, no new hit');
    o.record(p);assert.equal(memo(o.backing).hits,m0.hits+2,'then a hit');
    o.backing.trimReadCache();assert.equal(memo(o.backing).entries,0,'a trim drops it');
    const m1=memo(o.backing);o.record(p);
    assert.deepEqual(delta(m1,memo(o.backing)),{hits:0,firstUses:1,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:0},'after the trim: a first use');
  });}finally{o.close();}
});

test('C6 close drops the memo: after close the table and the store refuse FACTS_CLOSED with no position, and nothing is counted or kept',()=>{
  reset();const o=open(budget());const p=80;
  o.read(()=>{counters(o.backing);o.record(p);o.record(p);o.storeGet(p);o.storeGet(p);});
  const m0=memo(o.backing);o.close();
  const m1=memo(o.backing);
  assert.deepEqual({...m1,entries:undefined,bytes:undefined},{...m0,entries:undefined,bytes:undefined},'the counters are kept at close');
  assert.deepEqual([m1.entries,m1.bytes],[0,0],'no binding is left');
  const CLOSED={name:'RecordStoreError',code:'READ_UNAVAILABLE',message:'FACTS_CLOSED',reason:'FACTS_CLOSED',position:undefined};
  assert.deepEqual(outcome(()=>o.record(p)),{error:CLOSED},'the table');
  assert.deepEqual(outcome(()=>o.storeGet(p)),{error:CLOSED},'the store');
  assert.deepEqual(memo(o.backing),m1,'nothing counted after close');
});

test('admission only after a passed leaf check: a corrupted leaf is refused (WORK_FILE_MISMATCH) on both paths and nothing is memoized; restored, the position is admitted at its next first use',()=>{
  reset();const o=open(budget());const p=90;
  try{o.read(()=>{
    const m0=counters(o.backing),restore=flipLeaf(o.backing.table,p);
    assert.deepEqual(outcome(()=>o.record(p)),{error:WF});assert.deepEqual(outcome(()=>o.record(p)),{error:WF});
    assert.deepEqual(outcome(()=>o.storeGet(p)),{error:WF});
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:0,firstUses:3,storeHits:0,storeFirstUses:0,entries:0,bytes:0,bytesPeak:0},'three refused first uses, nothing memoized');
    restore();o.record(p);o.record(p);
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:1,firstUses:4,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES},'admitted after the passed check, then a hit');
  });}finally{o.close();}
});

test('no admission for a provisional position: record and store calls on the event being committed compute it in full every time and keep nothing; after its commit it is a first use',()=>{
  reset();const file=historyFile(fixture('budget-set-v2')),K=120;let seen,table;
  const TABLE_APPEND=EventRecordTable.prototype.append;
  EventRecordTable.prototype.append=function(...args){table=this;return TABLE_APPEND.apply(this,args);};
  commitHook=function(original,args){
    if(seen===undefined&&table!==undefined&&table.length-1===K){
      const store=entityRuntime(table.state).store,key=positionKey(K),m0=memo(this);
      const a=table.record(K),b=table.record(K),s1=store.get('event',key),s2=store.get('event',key);
      seen={a,b,s1,s2,m0,m1:memo(this),committed:this.table.length};
    }
    return original.apply(this,args);
  };
  let o;try{o=open(file);}finally{EventRecordTable.prototype.append=TABLE_APPEND;commitHook=undefined;}
  try{
    assert.ok(seen!==undefined,'the hook ran at position '+K);assert.equal(seen.committed,K,'K is provisional then (committed: '+seen.committed+')');
    counters(o.backing);
    assert.deepEqual(delta(seen.m0,seen.m1),{hits:0,firstUses:4,storeHits:0,storeFirstUses:2,entries:0,bytes:0,bytesPeak:0},'four full table computations (two of them the store\'s), two store first uses, nothing kept');
    assert.deepEqual(seen.b,seen.a);assert.notEqual(seen.b,seen.a);assert.deepEqual(seen.s2,seen.s1);assert.notEqual(seen.s2,seen.s1);
    o.read(()=>{const m0=memo(o.backing),c=o.record(K);assert.deepEqual(c,seen.a,'the committed record is the provisional one');
      assert.deepEqual(delta(m0,memo(o.backing)),{hits:0,firstUses:1,storeHits:0,storeFirstUses:0,entries:1,bytes:ENTRY_BYTES,bytesPeak:ENTRY_BYTES},'committed: a first use, admitted (this fixture\'s replay memoized nothing, so the peak rises from 0)');});
  }finally{o.close();}
});

test('no admission for an uncached line: a line over the cache\'s byte cap (2,097,153 bytes with its LF) is never cached, so its record is computed in full at every call and never memoized',()=>{
  reset();const events=fixture('budget-set-v2'),k=150,file=paddedFile(events,new Map([[k,BYTES+1]]));const o=open(file);
  try{o.read(()=>{
    const m0=counters(o.backing),cold0=o.backing.metrics().eventRereads;
    const a=o.record(k),b=o.record(k),s=o.storeGet(k);
    assert.deepEqual(b,a);assert.equal(o.backing.metrics().eventRereads,cold0+3,'three authenticated cold loads');
    assert.deepEqual(delta(m0,memo(o.backing)),{hits:0,firstUses:3,storeHits:0,storeFirstUses:1,entries:0,bytes:0,bytesPeak:0},'nothing memoized');
    assert.equal(s.position,k);
  });}finally{o.close();}
});

test('the memo is bounded by the cache\'s fixed entry count: at the default 64 entries it holds at most 64 bindings (65,536 charged bytes); at the largest configurable cache, 1,024 entries, at most 1 MiB; RECORD_MEMO_ENTRY_BYTES is 1,024',async()=>{
  reset();const {RECORD_MEMO_ENTRY_BYTES,HELD_EVENT_CACHE_ENTRIES}=await import('../src/held-event-backing.ts');
  assert.deepEqual([RECORD_MEMO_ENTRY_BYTES,HELD_EVENT_CACHE_ENTRIES],[ENTRY_BYTES,64]);
  for(const [cap,options] of [[64,{}],[1024,{storeOptions:{eventCacheEntries:1024}}]]){
    const o=open(budget(),options);
    try{o.read(()=>{
      counters(o.backing);for(let p=0;p<262;p++){o.storeGet(p);o.storeGet(p);}
      const m=memo(o.backing),bound=Math.min(cap,262);
      assert.equal(m.entries,bound,'cap '+cap+': one binding per cached position');assert.ok(m.entries<=o.backing.metrics().cachedEvents);
      assert.equal(m.bytesPeak,bound*ENTRY_BYTES,'cap '+cap+': the charged peak');assert.ok(m.bytesPeak<=cap*ENTRY_BYTES&&m.bytesPeak<=1024*1024);
    });}finally{o.close();}
  }
});

/** A per-position LRU of the calls (the count's model, count-record-memo-01.mjs): the calls it would have answered. */
const lruHits=(calls,n)=>{const m=new Map();let hits=0;for(const p of calls){if(m.has(p)){hits++;m.delete(p);m.set(p,1);}else{m.set(p,1);if(m.size>n)m.delete(m.keys().next().value);}}return hits;};
test('hit rate, the measured 100MiB pattern on a small fixture: position 5 every event, 4 on two events in three, and on those the previous event twice in a row (with its own line read first): every call the per-position LRU answers is a memo hit, at least 75% (100MiB: 77.8%)',t=>{
  reset();const o=open(budget());
  try{o.read(()=>{
    const m0=counters(o.backing),steps=[];
    for(let k=6;k<262;k++){steps.push(['call',5]);if(k%3!==0)steps.push(['read',k],['call',4],['call',k-1],['call',k-1]);}
    const calls=steps.filter(([kind])=>kind==='call').map(([,p])=>p);
    for(const [kind,p] of steps)if(kind==='read')o.backing.get(p);else o.storeGet(p);
    const d=delta(m0,memo(o.backing)),expected=lruHits(calls,64),rate=d.hits/calls.length;
    t.diagnostic('3C-2 hit rate pattern: calls='+calls.length+' hits='+d.hits+' firstUses='+d.firstUses+' storeHits='+d.storeHits+' rate='+rate.toFixed(4)+' lru4='+lruHits(calls,4)+' lru64='+expected);
    assert.equal(d.hits+d.firstUses,calls.length,'every call is a hit or a first use');
    assert.equal(d.hits,expected,'every call a per-position LRU of the cache\'s 64 entries answers is a hit');
    assert.equal(lruHits(calls,4),expected,'(here the same calls as a four-entry one)');
    assert.equal(d.storeHits,d.hits,'and a store hit (each call is a store call)');
    assert.ok(rate>=0.75,'rate '+rate);
  });}finally{o.close();}
});

test('hit rate during a replay (effects-v2: the replay\'s own record calls): the memo answers every call the per-position LRU answers, 324 of 329',t=>{
  reset();const events=fixture('effects-v2'),file=historyFile(events);const calls=[];
  const STORE=EventRecordTable.prototype.storeLookup,RECORD=EventRecordTable.prototype.record;
  if(STORE!==undefined)EventRecordTable.prototype.storeLookup=function(p){calls.push(p);return STORE.call(this,p);};
  else EventRecordTable.prototype.record=function(p){calls.push(p);return RECORD.call(this,p);};
  let o;try{o=open(file);}finally{if(STORE!==undefined)EventRecordTable.prototype.storeLookup=STORE;else EventRecordTable.prototype.record=RECORD;}
  try{
    const m=counters(o.backing);
    t.diagnostic('3C-2 replay effects-v2: calls='+calls.length+' hits='+m.hits+' firstUses='+m.firstUses+' storeHits='+m.storeHits+' storeFirstUses='+m.storeFirstUses+' bytesPeak='+m.bytesPeak);
    assert.equal(calls.length,329,'the replay\'s store reads of event records');
    assert.deepEqual([m.hits,m.firstUses,m.storeHits,m.storeFirstUses],[lruHits(calls,64),calls.length-lruHits(calls,64),lruHits(calls,64),calls.length-lruHits(calls,64)]);
    assert.equal(m.hits,324);
    const inputs=o.r.memoryInputs().values,b=o.backing.metrics();
    assert.equal(inputs.eventCacheLineBytes,b.cachedLineBytesPeak+m.bytesPeak,'the ledger\'s figure for the cache: line bytes peak plus the memo\'s charged bytes peak');
  }finally{o.close();}
});
