// MEM-01 3B commit 11 (3B-IMPL-NOTE-01 row 3B-R07: "Caches: admit after a checked load; verify the old page before
// overwrite; a new or rewritten page unadmitted until a checked load"; PSEUDOCODE-06 B3 admitKey/recycle/packetRead, scope
// narrowed by RULINGS-09 Q5 to record-store keys and spilled extents; RULINGS-07 Blind-4; TESTS-06 B8, B10, B11, B13).
// A stage-3A record store keeps two caches: the full key of a row after a checked load (comparisons and enumeration then
// read and hash nothing), and the payload of a row on disk after a checked load (reads of that row version then read
// nothing). Each is admitted only after the checked load, invalidated before a new version of the row is shown and at
// close, and holds copies only. Builder (Claude), 20 Nov 2026. "WF" = READ_UNAVAILABLE / WORK_FILE_MISMATCH. Budgets:
// zero (no cache: the head path), default (2 MiB keys, 1 MiB extents), full (8 MiB each: every row here fits). Rows:
//  KEY          disk rows at each budget: physical reads pinned for the puts and two lookup passes (zero: every comparison
//               reads; cached: none after the first checked load). B13 for the key class: (a) a byte changed after warming,
//               used once, restored: the zero budget refuses WF, a cached build answers with no read; (b) changed and
//               restored before any access: all answer; (c) kept changed, a true cold read (the verified root): WF at
//               every budget.
//  EXTENT       the same for the payload class through get().
//  MOVES        B13 (c) right after a row's new version is written: a replacement (new extent), a move from a body slab to
//               disk, and a move into a compacted file: the next lookup reads and checks the new bytes at every budget
//               (WF when they were changed), never a cached copy of the old version.
//  BLIND-4      append and overwrite with spare slots: a row a put wrote (new, or replacing a cached row) is not admitted;
//               its bytes changed before any read refuse WF at the first lookup and get at every budget; restored, the
//               row is admitted only after its checked load. Contrast mutant (receipts): admitting the bytes the put wrote
//               (publishing the write buffer) makes this row and MOVES red.
//  FAILED       a candidate whose checked load fails leaves every entry, the counters and the slab ring unchanged; a
//               clean recycle then a forced miss reads and checks again (WF when changed).
//  B8           persistent change at each budget: zero refuses at the first lookup; a warm cache answers until the CLOSE
//               sweep, which refuses WF, and the ledger does not seal; a clean twin seals.
//  THROWN       a put whose append fails after a partial write: WORK_FILE_IO, no entry admitted, entries unchanged.
//  B11          a deleted row's entry never answers for the row that reuses its id (shared 24-byte prefixes); a key over
//               the comparator's limit is never admitted and gives the head's error at every budget.
//  MODEL        seeded random programs (seed printed; IRONTRELLIS_TEST_R11_SEED) on a store with tiny caches (recycling),
//               one at the default budget and one at the zero budget, against the parent class (20c92aa8, vendored in
//               support/r07-parent; the head class F1 names; no cache): every answer equal after
//               every operation (puts, deletes, gets, lookups, ranks, enumerations, slab-to-disk moves, compactions,
//               verified roots); every entry equal to its row's bytes as they are; fewer physical reads. The random seed and
//               the fixed regression seed 275650022 (its programs never compacted) run every time; every program ends with
//               a forced compaction and a full read-back, so each run compacts at least once.
//  SCOPE        option-off and ledger-less stores have no cache and read as the zero budget; the defaults; the memory
//               bound (the budget in slabs, plus one 16 KiB address page per 4,096 rows), made by the first put and shown
//               to the ledger as table memory; access-only reads (hits, misses and admissions) move no version and keep
//               the enumeration; nothing held after close.
// Red on the parent (20c92aa8): no cache (every lookup reads; the census and audit are absent).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {CompactRecordStore as ParentRecordStore} from './support/r07-parent/compact-record-store.ts';
import {RowBytesCache} from '../src/s1/row-bytes-cache.ts';
import {recordKey} from '../src/state-records.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
if(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1')setLedgerSeamsForTests({denseAudit:true});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'record-cache-3b-r07-'))));fs.chmodSync(d,0o700);return d;};
const MiB=1024*1024;
const BUDGETS={zero:{keyCacheBytes:0,extentCacheBytes:0},default:{},full:{keyCacheBytes:8*MiB,extentCacheBytes:8*MiB}};
const WF='WORK_FILE_MISMATCH';
const reason=fn=>{try{fn();}catch(e){return e.detail?.reason??e.code??String(e.message);}return 'OK';};
const flipAt=(fd,at)=>{const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,at);b[0]^=1;fs.writeSync(fd,b,0,1,at);};
/** Shared 24-byte prefix (every lookup compares the full keys of the rows it passes). */
const S=i=>'agent:shared-prefix-long-enough-'+String(i).padStart(4,'0');
/** Distinct 24-byte prefixes (a lookup compares only the row with its own prefix). */
const D=i=>'k'+String(i).padStart(3,'0')+'-distinct-prefix-row';
/** A record store as the entity runtime makes it (its two providers registered), with its writes recorded. */
function open(budget,{ledger='3A',bodyBudgetBytes=0,Store=CompactRecordStore,...more}={}){
  const l=ledger==='3A'?new OwnerMemoryLedger({stage3A:true}):ledger==='off'?new OwnerMemoryLedger():undefined;
  const writes=[];
  const s=new Store({...(l?{memoryLedger:l}:{}),tempParent:temp(),bodyBudgetBytes,...(typeof budget==='string'?BUDGETS[budget]:budget),...more,wrote:(fd,offset,n)=>{writes.push([fd,offset,n]);}});
  if(l){l.registerCounted('storeBodies',()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion,'bodiesInMemory');l.registerCounted('storeTables',()=>s.privateTableBuffers(),()=>s.tableBackingVersion,'tables');}
  /** Where key's payload ([key bytes u32][key][body]) is now: its last copy in the newest open work file holding one. */
  const locate=key=>{
    const k=Buffer.from(key,'utf8'),pattern=Buffer.alloc(4+k.length);pattern.writeUInt32LE(k.length,0);k.copy(pattern,4);
    for(const fd of [...new Set(writes.map(w=>w[0]))].reverse()){
      let size;try{size=fs.fstatSync(fd).size;}catch{continue;}
      const b=Buffer.alloc(size);fs.readSync(fd,b,0,size,0);const at=b.lastIndexOf(pattern);if(at>=0)return [fd,at,4+k.length];
    }
    throw Error('not on disk: '+key);
  };
  /** The second byte of key's body on disk changed (its leaf no longer matches); again restores it. */
  const flip=key=>{const [fd,offset,n]=locate(key);flipAt(fd,offset+n+1);};
  return {s,l,flip,locate,reads:()=>s.metrics().workFileReads,put:(key,body)=>s.put('agent',key,body),has:key=>s.has('agent',key),get:key=>s.get('agent',key),
    census:()=>s.cacheCensus(),close(){s.close();l?.close();}};
}
const body=(i,pad=0)=>({id:'row:'+i,n:i,pad:'p'.repeat(pad)});
const without=(c,...keys)=>c===undefined?undefined:Object.fromEntries(Object.entries(c).filter(([k])=>!keys.includes(k)));

test('KEY at zero, default and full budgets: reads pinned; B13 (a) warm transient, (b) restored before access, (c) kept changed with a true cold read',()=>{
  const want={zero:{puts:26,first:30,second:30,a:'WF'},default:{puts:5,first:1,second:0,a:'OK'},full:{puts:5,first:1,second:0,a:'OK'}};
  for(const name of Object.keys(BUDGETS)){
    const t=open(name);
    for(let i=0;i<6;i++)t.put(S(i),body(i));
    const puts=t.reads();for(let i=0;i<6;i++)assert.equal(t.has(S(i)),true);
    const first=t.reads()-puts;for(let i=0;i<6;i++)assert.equal(t.has(S(i)),true);
    const second=t.reads()-puts-first;
    assert.deepEqual({puts,first,second},{puts:want[name].puts,first:want[name].first,second:want[name].second},name+': physical reads');
    // (a) warm, change, use once, restore before any reload or sweep.
    t.flip(S(3));const before=t.reads(),a=reason(()=>assert.equal(t.has(S(3)),true));t.flip(S(3));
    assert.equal(a==='OK'?'OK':a===WF?'WF':a,want[name].a,name+': (a)');
    if(name!=='zero')assert.equal(t.reads(),before,name+': (a) answered from the checked entry, no read');
    assert.equal(t.has(S(3)),true,name+': restored');
    // (b) changed and restored before any access.
    t.flip(S(4));t.flip(S(4));assert.equal(reason(()=>t.has(S(4))),'OK',name+': (b)');
    // (c) kept changed: a true cold read refuses at every budget.
    t.flip(S(2));assert.equal(reason(()=>t.s.verifiedRoot()),WF,name+': (c) the verified root reads every row');t.flip(S(2));
    assert.equal(reason(()=>t.s.verifiedRoot()),'OK');
    if(name!=='zero')assert.equal(t.census().keys.entries,6,name+': one entry per row');
    t.close();
  }
});

test('EXTENT at zero, default and full budgets: get() reads pinned; B13 (a), (b), (c) for the payload class',()=>{
  const want={zero:{first:36,second:36,a:'WF'},default:{first:6,second:0,a:'OK'},full:{first:6,second:0,a:'OK'}};
  for(const name of Object.keys(BUDGETS)){
    const t=open(name);
    for(let i=0;i<6;i++)t.put(S(i),body(i,40));
    for(let i=0;i<6;i++)t.has(S(i));
    const start=t.reads();for(let i=0;i<6;i++)assert.deepEqual(t.get(S(i)),body(i,40));
    const first=t.reads()-start;for(let i=0;i<6;i++)assert.deepEqual(t.get(S(i)),body(i,40));
    const second=t.reads()-start-first;
    assert.deepEqual({first,second},{first:want[name].first,second:want[name].second},name+': physical reads');
    t.flip(S(1));const before=t.reads();let got;const a=reason(()=>{got=t.get(S(1));});t.flip(S(1));
    assert.equal(a==='OK'?'OK':a===WF?'WF':a,want[name].a,name+': (a)');
    if(name!=='zero'){assert.deepEqual(got,body(1,40),name+': (a) the checked copy');assert.equal(t.reads(),before);}
    const copy=t.get(S(1));copy.pad='changed by the caller';assert.deepEqual(t.get(S(1)),body(1,40),name+': a caller cannot change an entry');
    t.flip(S(5));t.flip(S(5));assert.deepEqual(t.get(S(5)),body(5,40),name+': (b)');
    t.flip(S(0));assert.equal(reason(()=>t.s.verifiedRoot()),WF,name+': (c)');t.flip(S(0));
    if(name!=='zero')assert.equal(t.census().extents.entries,6);
    t.close();
  }
});

test('MOVES: right after a replacement, a slab-to-disk move and a compaction move, the next use reads and checks the new bytes at every budget',()=>{
  for(const name of Object.keys(BUDGETS)){
    // a replacement: a new extent for a warm row.
    const t=open(name);for(let i=0;i<4;i++)t.put(S(i),body(i));for(let i=0;i<4;i++){t.has(S(i));t.get(S(i));}
    let r=t.reads();t.has(S(2));t.get(S(2));if(name!=='zero')assert.equal(t.reads(),r,name+': the warm row answers from its checked entries');
    t.put(S(2),body(22));t.flip(S(2));
    r=t.reads();assert.equal(reason(()=>t.has(S(2))),WF,name+': replacement, lookup');assert.ok(t.reads()>r,'read');
    assert.equal(reason(()=>t.get(S(2))),WF,name+': replacement, get');t.flip(S(2));assert.deepEqual(t.get(S(2)),body(22));t.close();
    // a move from a body slab to disk (two 1 KiB slabs; the oldest slab's rows are written to disk when a third is needed).
    const m=open(name,{bodyBudgetBytes:2048,slabBytes:1024});
    for(let i=0;i<4;i++)m.put(S(i),body(i,150));for(let i=0;i<4;i++){m.has(S(i));m.get(S(i));}
    assert.equal(m.reads(),0,'slab rows read nothing from disk');
    for(let i=4;i<12;i++)m.put(S(i),body(i,150));
    const moved=[0,1,2,3].filter(i=>{try{m.locate(S(i));return true;}catch{return false;}});
    assert.ok(moved.length>0,name+': rows moved to disk');m.flip(S(moved[0]));
    r=m.reads();assert.equal(reason(()=>m.has(S(moved[0]))),WF,name+': moved row, lookup');assert.ok(m.reads()>r);
    assert.equal(reason(()=>m.get(S(moved[0]))),WF,name+': moved row, get');m.flip(S(moved[0]));m.close();
    // a move into a compacted file.
    const c=open(name,{compactionAllowanceBytes:0});for(let i=0;i<10;i++)c.put(S(i),body(i,60));
    for(let i=0;i<10;i++){c.has(S(i));c.get(S(i));}
    for(let i=0;i<8;i++)assert.equal(c.s.delete('agent',S(i)),true);
    c.s.commit();assert.equal(c.s.metrics().workFileCompactions,1,'compacted');
    c.flip(S(9));r=c.reads();assert.equal(reason(()=>c.has(S(9))),WF,name+': compacted row, lookup');assert.ok(c.reads()>r);
    assert.equal(reason(()=>c.get(S(9))),WF,name+': compacted row, get');c.flip(S(9));assert.deepEqual(c.get(S(9)),body(9,60));c.close();
  }
});

test('BLIND-4: append and overwrite with spare slots: a row a put wrote is unadmitted until its bytes pass a checked load',()=>{
  for(const name of Object.keys(BUDGETS)){
    const t=open(name);
    // append: the only row (no comparison during the put).
    t.put(D(1),body(1));
    t.flip(D(1));let r=t.reads();
    assert.equal(reason(()=>t.has(D(1))),WF,name+': append, first lookup');assert.equal(t.reads(),r+1,'one checked load');
    assert.equal(reason(()=>t.get(D(1))),WF,name+': append, first get');t.flip(D(1));
    if(name!=='zero'){const c=t.census();assert.deepEqual([c.keys.entries,c.extents.entries,c.keys.admitted,c.extents.admitted],[0,0,0,0],name+': nothing admitted by the put or the failed loads');
      assert.ok(c.keys.freeSlabs>0&&c.extents.freeSlabs>0,'spare slots');}
    assert.equal(t.has(D(1)),true);assert.deepEqual(t.get(D(1)),body(1));
    if(name!=='zero'){const c=t.census();assert.deepEqual([c.keys.entries,c.extents.entries],[1,1],name+': admitted after the checked loads');}
    // overwrite: a warm row replaced.
    t.put(D(1),body(2));
    t.flip(D(1));r=t.reads();
    assert.equal(reason(()=>t.get(D(1))),WF,name+': overwrite, first get');assert.ok(t.reads()>r);
    assert.equal(reason(()=>t.has(D(1))),WF,name+': overwrite, first lookup');t.flip(D(1));
    if(name!=='zero'){const c=t.census();assert.deepEqual([c.keys.entries,c.extents.entries,c.keys.invalidated,c.extents.invalidated],[0,0,1,1],name+': the old entries invalidated, nothing new admitted');}
    assert.deepEqual(t.get(D(1)),body(2));assert.equal(t.has(D(1)),true);
    t.close();
  }
});

test('FAILED: a candidate whose checked load fails leaves the entries, counters and slab ring unchanged; a clean recycle then a forced miss reads and checks again',()=>{
  // extents: three entries fit one slab; keys off, so each get admits exactly its own row.
  const t=open({keyCacheBytes:0,extentCacheBytes:3*(8+4+D(0).length+JSON.stringify(body(0,40)).length)},{});
  for(let i=0;i<5;i++)t.put(D(i),body(i,40));
  for(let i=0;i<3;i++)t.get(D(i));
  const full=t.census().extents;assert.deepEqual([full.entries,full.slabs,full.recycledSlabs],[3,1,0],'the slab is full');
  t.flip(D(3));assert.equal(reason(()=>t.get(D(3))),WF,'the candidate refuses');
  assert.deepEqual(without(t.census().extents,'misses'),without(full,'misses'),'entries, counters and ring unchanged');
  let r=t.reads();for(let i=0;i<3;i++)t.get(D(i));assert.equal(t.reads(),r,'the old entries still answer');
  t.flip(D(3));t.get(D(3));
  const after=t.census().extents;assert.deepEqual([after.entries,after.recycledSlabs,after.recycledEntries],[1,1,3],'a clean admission recycled the slab');
  r=t.reads();t.get(D(0));assert.equal(t.reads(),r+3,'forced miss: checked loads again (two comparisons with keys off, then the payload)');
  t.get(D(1));t.flip(D(1));assert.equal(t.census().extents.entries,3);r=t.reads();
  // D(1) was admitted again; recycle it with clean admissions, then the changed bytes are read and refused.
  t.get(D(4));assert.equal(t.census().extents.recycledSlabs,2);
  assert.equal(reason(()=>t.get(D(1))),WF,'forced miss after the recycle: WF');t.flip(D(1));
  t.close();
  // keys: the same with distinct prefixes (a lookup compares only its own row).
  const k=open({keyCacheBytes:3*(8+Buffer.byteLength(recordKey('agent',D(0)))),extentCacheBytes:0});
  for(let i=0;i<5;i++)k.put(D(i),body(i));
  for(let i=0;i<3;i++)k.has(D(i));
  const kf=k.census().keys;assert.deepEqual([kf.entries,kf.slabs],[3,1]);
  k.flip(D(3));assert.equal(reason(()=>k.has(D(3))),WF);assert.deepEqual(without(k.census().keys,'misses'),without(kf,'misses'),'keys unchanged');
  r=k.reads();for(let i=0;i<3;i++)k.has(D(i));assert.equal(k.reads(),r);
  k.flip(D(3));k.close();
});

test('B8: a changed row kept changed: zero refuses at the first lookup; a warm cache answers until the CLOSE sweep refuses WF and nothing seals; a clean twin seals',()=>{
  for(const name of Object.keys(BUDGETS))for(const changed of [true,false]){
    const t=open(name);t.l.latchSealEligibility();
    for(let i=0;i<5;i++)t.put(S(i),body(i,30));for(let i=0;i<5;i++){t.has(S(i));t.get(S(i));}
    if(changed)t.flip(S(1));
    const lookup=reason(()=>t.has(S(1))),get=reason(()=>t.get(S(1)));
    assert.deepEqual([lookup,get],changed&&name==='zero'?[WF,WF]:['OK','OK'],name+' changed='+changed+': lookups');
    const sweep=reason(()=>t.l.sealPoint('CLOSE',()=>[...t.s.workFiles()]));
    assert.equal(sweep,changed?WF:'OK',name+': the CLOSE sweep');
    t.s.close();t.l.close();
    assert.deepEqual({...t.l.sealOutcome()},{eligible:true,seal:changed?'NOT_SEALED':'SEALED'},name+' changed='+changed);
  }
});

test('THROWN: a put whose append fails after a partial write refuses WORK_FILE_IO; no entry admitted; entries unchanged',()=>{
  for(const name of ['default','full']){
    let armed=0;
    const t=open(name,{fault:op=>{if(op!=='write'||armed===0)return;armed++;if(armed===2)return {maximumBytes:3};throw Object.assign(new Error('injected'),{code:'EIO'});}});
    for(let i=0;i<4;i++)t.put(S(i),body(i));for(let i=0;i<4;i++){t.has(S(i));t.get(S(i));}
    const before=t.census();armed=1;
    const e=reason(()=>t.put(S(2),body(99)));
    assert.equal(e,'WORK_FILE_IO',name);
    const after=t.census();
    for(const k of ['keys','extents'])assert.deepEqual(without(after[k],'hits','misses'),without(before[k],'hits','misses'),name+' '+k+': unchanged');
    assert.equal(reason(()=>t.has(S(2))),'WORK_FILE_IO','the store stays failed');
    t.s.close();t.l.close();
  }
});

test('B11: a deleted row\'s entry never answers for the row that reuses its id; a key over the comparator limit is never admitted and gives the head error',()=>{
  const outcomes={};
  for(const name of Object.keys(BUDGETS)){
    const t=open(name),A=S(1),B=S(2);
    t.put(A,body(1));t.put(S(9),body(9));assert.equal(t.has(A),true);
    assert.equal(t.s.delete('agent',A),true);t.put(B,body(2));
    assert.equal(t.has(A),false,name+': the reused row is B, not A');assert.equal(t.has(B),true);assert.deepEqual(t.get(B),body(2));
    assert.deepEqual([...t.s.keys()],[recordKey('agent',B),recordKey('agent',S(9))],name+': keys');
    assert.equal(t.s.rank(recordKey('agent',S(5))),1,name+': rank');
    // over the limit: the long key's own row is put first (no comparison); a later key with its prefix compares with it.
    const long='agent:long-'+'x'.repeat(4100);t.put(long,body(3));
    const r1=reason(()=>t.put('agent:long-'+'x'.repeat(30),body(4))),r2=reason(()=>t.has(long)),r3=reason(()=>t.has(long));
    outcomes[name]=[r1,r2,r3];
    if(name!=='zero'){const c=t.census().keys,a=t.s.cacheAudit();assert.ok(c.entries<=2&&a.keys===c.entries,name+': only the two short keys can be held ('+c.entries+')');
      assert.equal(a.stale,0);}
    t.close();
  }
  assert.notEqual(outcomes.zero[0],'OK','the head comparator refuses the over-limit key');
  assert.deepEqual(outcomes.default,outcomes.zero);assert.deepEqual(outcomes.full,outcomes.zero);
});

const SEED=Number(process.env.IRONTRELLIS_TEST_R11_SEED??Math.floor(Math.random()*2**31));
// Seed 275650022: none of its six random programs compacted (the coverage line below failed on it, 6 Dec 2026). It runs every
// time as a fixed regression case beside the random seed, and every program now ends with a forced compaction (below).
const R11_REGRESSION_SEED=275650022;
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
// The name is fixed (the gate's lost-test-names row compares names between runs); the seed is printed below (# r11 model seed).
test('MODEL seeded random programs (IRONTRELLIS_TEST_R11_SEED, the seed printed): tiny and default caches against the parent class (20c92aa8, no cache), every answer equal after every operation',()=>{
  const opts={bodyBudgetBytes:6*1024,slabBytes:2*1024,compactionAllowanceBytes:2048};
  const keyAt=i=>i<12?S(i):i<24?D(i):i<30?'agent:shared-prefix-long-enough-\u{1F600}'+i:'agent:shared-prefix-long-enough-'+'w'.repeat(3990)+i;
  const T=j=>'agent:shared-prefix-long-enough-tail'+j;
  for(const base of SEED===R11_REGRESSION_SEED?[SEED]:[SEED,R11_REGRESSION_SEED]){
  let readsRef=0,readsCand=0,audits=0,recycled=0,moves=0,compactions=0,randomCompactions=0,forcedRounds=0;
  for(let run=0;run<6;run++){
    const seed=(base+run)>>>0,r=rng(seed);
    const stores=[open('zero',{...opts,Store:ParentRecordStore}),open({keyCacheBytes:420,extentCacheBytes:1400},opts),open('default',opts),open('zero',opts)],rootReads=[0,0,0,0];
    const keyOf=()=>{const i=Math.floor(r()*36);const kind=r()<0.6?'agent':'intent';return [kind,keyAt(i)];};
    const outcome=fn=>{try{return JSON.stringify(fn())??'undefined';}catch(e){return 'E:'+(e.detail?.reason??e.code??e.message);}};
    // One operation on the four stores: every answer equal to the parent class's.
    const step=(f,what,root=false)=>{
      // f17 (MR-123): a verified root after the first reads only the rows written since the last one (and their index
      // neighbours), so its reads are not the parent's full sweep; the read parity below is of every other operation.
      const results=stores.map((t,i)=>{const before=t.reads(),o=outcome(()=>f(t.s));if(root)rootReads[i]+=t.reads()-before;return o;});
      assert.equal(results[1],results[0],'seed '+seed+' '+what+' tiny');assert.equal(results[2],results[0],'seed '+seed+' '+what+' default');assert.equal(results[3],results[0],'seed '+seed+' '+what+' zero budget');
    };
    const audit=what=>{for(const t of stores.slice(1,3)){const a=t.s.cacheAudit();audits+=a.keys+a.extents;assert.equal(a.stale,0,'seed '+seed+' '+what+': every entry equals its row');}};
    for(let op=0;op<300;op++){
      const p=r(),[kind,key]=keyOf(),size=r()<0.1?2500:Math.floor(r()*500),n=Math.floor(r()*1e6);
      let f;
      if(p<0.35)f=s=>s.put(kind,key,{k:key,n,pad:'q'.repeat(size)});
      else if(p<0.45)f=s=>s.delete(kind,key);
      else if(p<0.62)f=s=>s.get(kind,key);
      else if(p<0.74)f=s=>s.has(kind,key);
      else if(p<0.78)f=s=>s.joinedPosition(kind,key);
      else if(p<0.82)f=s=>s.rank(recordKey(kind,key));
      else if(p<0.86)f=s=>[...s.keys()];
      else if(p<0.89)f=s=>[...s.intentRecordsAfter(null)];
      else if(p<0.92)f=s=>[...s.entries()].length;
      else if(p<0.96)f=s=>{s.commit();return s.metrics().workFileCompactions;};
      else f=s=>s.verifiedRoot();
      step(f,'op '+op,p>=0.96);
      if(op%20===19)audit('op '+op);
    }
    // The forced compaction, after every program's random operations (a random program need not reach one): large rows
    // written and deleted until a commit compacts (each commit compared, so all four compact together), then every row of the
    // key space read back through the new file, enumerated and rooted, and every entry audited.
    const reached=stores[0].s.metrics().workFileCompactions;randomCompactions+=reached;
    for(let round=1;stores[0].s.metrics().workFileCompactions===reached;round++){
      assert.ok(round<=256,'seed '+seed+': no compaction after 256 forced rounds');forcedRounds++;
      for(let j=0;j<3;j++)step(s=>s.put('agent',T(j),{k:T(j),n:round*10+j,pad:'q'.repeat(2500)}),'forced round '+round+' put '+j);
      for(let j=0;j<3;j++)step(s=>s.delete('agent',T(j)),'forced round '+round+' delete '+j);
      step(s=>{s.commit();return s.metrics().workFileCompactions;},'forced round '+round+' commit');
    }
    for(let i=0;i<36;i++)for(const kind of ['agent','intent']){
      step(s=>s.get(kind,keyAt(i)),'after the forced compaction get '+kind+' '+i);step(s=>s.has(kind,keyAt(i)),'after the forced compaction has '+kind+' '+i);
    }
    step(s=>[...s.keys()],'after the forced compaction keys');step(s=>[...s.entries()].length,'after the forced compaction entries');
    step(s=>[...s.intentRecordsAfter(null)],'after the forced compaction intents');step(s=>s.verifiedRoot(),'after the forced compaction root',true);
    audit('after the forced compaction');
    readsRef+=stores[0].reads()-rootReads[0];readsCand+=stores[1].reads()-rootReads[1];assert.equal(stores[3].reads()-rootReads[3],stores[0].reads()-rootReads[0],'seed '+seed+': outside verified roots the zero budget reads as the parent class');
    const c=stores[1].census();recycled+=c.keys.recycledSlabs+c.extents.recycledSlabs;
    compactions+=stores[0].s.metrics().workFileCompactions;moves+=stores[0].s.metrics().workFileAppendedBytes>0?1:0;
    for(const t of stores)t.close();
  }
  console.log('# r11 model seed',base,base===SEED?'(this run)':'(fixed regression)',JSON.stringify({readsRef,readsCand,audits,recycled,compactions,randomCompactions,forcedRounds}));
  assert.ok(readsCand<readsRef,'seed '+base+': fewer physical reads: '+readsCand+' < '+readsRef);
  assert.ok(audits>0&&recycled>0&&compactions>0,'seed '+base+': entries audited, slabs recycled, files compacted');
  }
});

test('SCOPE: option-off and ledger-less stores have no cache and read as the zero budget; defaults; the memory bound and its ledger view; nothing held after close',()=>{
  const run=t=>{for(let i=0;i<8;i++)t.put(S(i),body(i));for(let i=0;i<8;i++){t.has(S(i));t.get(S(i));}return t.reads();};
  const zero=open('zero'),off=open('default',{ledger:'off'}),none=open('default',{ledger:'none'});
  const reads=[run(zero),run(off),run(none)];assert.deepEqual(reads,[reads[0],reads[0],reads[0]],'option-off and ledger-less read as the zero budget');
  assert.deepEqual({...off.census()},{keys:undefined,extents:undefined});assert.deepEqual({...none.census()},{keys:undefined,extents:undefined});
  assert.equal([...off.s.privateTableBuffers()].length,[...zero.s.privateTableBuffers()].length,'option-off shows no cache memory');
  for(const t of [zero,off,none])t.close();
  const d=open('default'),c0=d.census();
  assert.deepEqual([c0.keys.budgetBytes,c0.extents.budgetBytes,c0.keys.slabBytes,c0.extents.slabBytes,c0.keys.maxEntryBytes,c0.extents.maxEntryBytes],[2*MiB,MiB,256*1024,256*1024,8+4096,8+65536]);
  assert.deepEqual([c0.keys.slabs,c0.keys.addressPages,c0.extents.slabs],[0,0,0],'nothing made before the first row');
  const v0=d.s.tableBackingVersion,twin=open('zero');d.put(S(0),body(0));twin.put(S(0),body(0));
  assert.ok(d.s.tableBackingVersion>v0,'the first put made the caches (a write)');
  const c1=d.census();assert.deepEqual([c1.keys.slabs,c1.keys.addressPages,c1.extents.slabs,c1.extents.addressPages,c1.keys.allocatedBytes+c1.extents.allocatedBytes],[1,1,1,1,2*256*1024+2*16384],'the initial slabs and one address page each');
  assert.equal([...d.s.privateTableBuffers()].length,[...twin.s.privateTableBuffers()].length+4,'the ledger sees every slab and address page');
  run(d);run(twin);
  const v1=d.s.tableBackingVersion,order=[...d.s.privateTableBuffers()].map(b=>b.buffer),r1=d.reads();
  for(let i=0;i<8;i++){d.has(S(i));d.get(S(i));d.has(S(100+i));}const ck=d.census();assert.ok(ck.keys.hits>0&&ck.extents.hits>0);
  assert.equal(d.s.tableBackingVersion,v1,'access-only reads move no version');assert.equal(d.reads(),r1);
  assert.deepEqual([...d.s.privateTableBuffers()].map(b=>b.buffer),order,'and keep the enumeration');
  twin.close();
  d.l.sample();d.close();
  const closed=d.s.cacheCensus();assert.deepEqual([closed.keys.closed,closed.keys.entries,closed.keys.slabs,closed.extents.slabs],[true,0,0,0],'dropped at close');
  // the bound: a 64 KiB key budget under 3,000 rows (slab rows: no disk), every row compared.
  const b=open({keyCacheBytes:64*1024,extentCacheBytes:0},{bodyBudgetBytes:4*MiB});
  for(let i=0;i<3000;i++)b.put(S(i),body(i));for(let i=0;i<3000;i++)b.has(S(i));
  const cb=b.census().keys;
  assert.ok(cb.slabs*cb.slabBytes===64*1024&&cb.entryBytes<=64*1024,'the budget in slabs');assert.equal(cb.allocatedBytes,64*1024+cb.addressPages*16384);
  assert.equal(cb.addressPages,1,'one address page for 3,000 rows');assert.ok(cb.recycledSlabs>0,'recycled under the bound');
  assert.equal(b.s.cacheAudit().stale,0);b.l.sample();b.close();
});

test('cache growth retains every previous backing and reaches its full budget',()=>{
  for(const budget of [2*MiB,MiB]){
    let version=0;
    const cache=new RowBytesCache(budget,256*1024,1024,()=>version++);
    const previous=new Set();
    for(let segment=1;segment<=9;segment++){
      const priorVersion=version;
      cache.reserve(segment*4096);
      const live=new Set([...cache.buffers()].map(b=>b.buffer));
      for(const backing of previous)assert.ok(live.has(backing));
      for(const backing of live)previous.add(backing);
      assert.ok(version>priorVersion);
      assert.equal(cache.allocatedBytes,Math.min(segment*256*1024,budget)+segment*16384);
      assert.equal([...live].reduce((sum,b)=>sum+b.byteLength,0),cache.allocatedBytes);
    }
    cache.close();
  }
});
