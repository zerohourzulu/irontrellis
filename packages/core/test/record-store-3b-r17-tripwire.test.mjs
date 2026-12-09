// MEM-01 3B commit 16 (3B-IMPL-NOTE-01 row 3B-R17: "Seeded model test per trusted-memory structure, seed in receipt;
// ascending-key tripwire"; RULINGS-07 F1: "the strictly-ascending-keys tripwire in the final verified-root sweep").
// Builder (Claude), 20 Nov 2026. The verified root of a record store reads every row's full key from its authenticated
// bytes (never from the key cache) and refuses WORK_FILE_MISMATCH, with the store left failed, when a key is not strictly
// above the one before it. Rows:
//  TRIPWIRE  a faulted copy of this class, made at test time from src/s1/compact-record-store.ts with one change (the key
//            cache keeps a row's key when the row is deleted and its id reused: "stale key after row reuse"), runs a fixed
//            program: rows with a shared 24-byte prefix (every comparison reads the full keys), one deleted, its id
//            reused by a higher key, then inserts that compare with the reused row through its stale key. The rows are
//            then out of order: the verified root refuses WORK_FILE_MISMATCH and every later use refuses with it. The same
//            program on this class gives the ordered keys and the root of the parent class (support/r07-parent, no cache).
//  MODEL     seeded random programs (seed printed; IRONTRELLIS_TEST_R17_SEED replays one) at the product cache sizes and
//            with tiny caches, against the parent class: 8,000 keys (more than one 4,096-row segment, so the key cache
//            grows), 20,000 operations (the last 8,000 churn 400 keys with larger bodies): puts (new, replacing, and
//            reusing deleted rows' ids), deletes, get, has, rank, slab-to-disk moves and compactions; every answer equal after every operation; every 1,000 operations and at
//            the end keys() strictly ascending and equal to a sorted model, and the verified root equal to the parent's.
// Red on the parent (b2d4e6e9): TRIPWIRE (the faulted copy returns a root over rows out of order). Contrast (receipts):
// the same stale-key change made to src turns TRIPWIRE's twin and MODEL red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {CompactRecordStore as ParentRecordStore} from './support/r07-parent/compact-record-store.ts';
import {compareRecordKeys,recordKey} from '../src/state-records.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
if(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1')setLedgerSeamsForTests({denseAudit:true});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'record-store-3b-r17-'))));fs.chmodSync(d,0o700);return d;};
const WF='WORK_FILE_MISMATCH';
const reason=fn=>{try{fn();}catch(e){return e.detail?.reason??e.code??String(e.message);}return 'OK';};
/** Keys with a shared prefix longer than the index's 24 bytes: every comparison reads full keys (cached or loaded). */
const S=i=>'agent:shared-prefix-long-enough-'+String(i).padStart(5,'0');
const body=(i,pad=0)=>({id:'row:'+i,n:i,pad:'p'.repeat(pad)});
/** A record store as the entity runtime makes it on a stage-3A ledger (its two providers registered); no ledger for the parent. */
function open(Store,options={}){
  const l=Store===ParentRecordStore?undefined:new OwnerMemoryLedger({stage3A:true});
  const s=new Store({...(l?{memoryLedger:l}:{}),tempParent:temp(),...options});
  if(l){l.registerCounted('storeBodies',()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion,'bodiesInMemory');l.registerCounted('storeTables',()=>s.privateTableBuffers(),()=>s.tableBackingVersion,'tables');}
  return {s,l,close(){try{s.close();}catch{}l?.close();}};
}
/** This class with one fault: the key cache is not invalidated when a row is deleted or its id reused. */
const FAULT_FROM='#uncache(id: number): void { this.#keys?.invalidate(id); this.#extents?.invalidate(id); }';
const FAULT_TO='#uncache(id: number): void { this.#extents?.invalidate(id); }';
async function faultedClass(){
  const src=new URL('../src/s1/compact-record-store.ts',import.meta.url),text=fs.readFileSync(src,'utf8');
  assert.equal(text.split(FAULT_FROM).length,2,'the fault point (the key cache invalidation) is in the source exactly once');
  const absolute=text.replace(/from '(\.\.?\/[^']+)'/g,(_,rel)=>"from '"+new URL(rel,src).href+"'");
  const file=path.join(temp(),'faulted-compact-record-store.mts');fs.writeFileSync(file,absolute.replace(FAULT_FROM,FAULT_TO));
  return (await import(pathToFileURL(file).href)).CompactRecordStore;
}
/** The fixed program: ten rows; the fourth deleted and its id reused by a higher key; then inserts between them. */
function program(s){
  for(const i of [10,20,30,40,50,60,70,80,90,100])s.put('agent',S(i),body(i));
  [...s.keys()];
  s.delete('agent',S(40));s.put('agent',S(95),body(95));
  for(const i of [41,42,43,44,45,46,47,48,49,51,52,53,54,55,56,57,58,59,91,92,93,94,96,97,98,99])s.put('agent',S(i),body(i));
}

test('TRIPWIRE: a key cache that keeps a deleted row\'s key misplaces later rows; the verified root refuses WORK_FILE_MISMATCH and the store stays failed; this class gives the ordered keys and the parent\'s root',async()=>{
  // this class first (the contrast in src fails here, on behavior), then the faulted copy.
  const t=open(CompactRecordStore),p=open(ParentRecordStore);
  for(const o of [t,p])program(o.s);
  const expected=[10,20,30,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,70,80,90,91,92,93,94,95,96,97,98,99,100].map(i=>recordKey('agent',S(i)));
  const root=p.s.verifiedRoot(),verified=o=>{try{return o.s.verifiedRoot();}catch(e){return 'refused '+(e.detail?.reason??e.message);}};
  assert.equal(verified(t),root,'this class: the parent\'s verified root');assert.equal(t.s.root(),root);
  assert.deepEqual([...t.s.keys()],expected,'this class: every key, in order');assert.deepEqual([...p.s.keys()],expected,'the parent class: every key, in order');
  const Faulted=await faultedClass(),f=open(Faulted);program(f.s);
  // the faulted store really holds rows out of order: its rank of the reused row's key differs from the true rank.
  assert.notDeepEqual(expected.map(k=>reason(()=>f.s.rank(k))==='OK'?f.s.rank(k):-1),expected.map((_,i)=>i),'the fault put rows out of order');
  assert.equal(reason(()=>f.s.verifiedRoot()),WF,'the verified root refuses the rows out of order');
  assert.equal(reason(()=>f.s.has('agent',S(10))),WF,'the store stays failed');assert.equal(reason(()=>f.s.verifiedRoot()),WF);
  for(const o of [f,t,p])o.close();
});

const SEED=Number(process.env.IRONTRELLIS_TEST_R17_SEED??Math.floor(Math.random()*2**31));
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
test('MODEL: seeded programs at the product cache sizes and with tiny caches against the parent class: 8,000 keys, 20,000 operations with row reuse, moves and compactions; every answer equal; keys strictly ascending; verified roots equal',ctx=>{
  ctx.diagnostic('R17 model seed '+SEED);
  const KEYS=8000,OPS=20000,r=rng(SEED),opts={bodyBudgetBytes:256*1024,slabBytes:32*1024,compactionAllowanceBytes:64*1024};
  const stores=[open(ParentRecordStore,opts),open(CompactRecordStore,opts),open(CompactRecordStore,{...opts,keyCacheBytes:4096,extentCacheBytes:4096})];
  const model=new Map(),outcome=fn=>{try{return JSON.stringify(fn())??'undefined';}catch(e){return 'E:'+(e.detail?.reason??e.code??e.message);}};
  let reused=0,deletes=0,free=0;
  const check=op=>{
    const sorted=[...model.keys()].sort(compareRecordKeys);
    for(const [i,o] of stores.entries()){const keys=[...o.s.keys()];
      for(let k=1;k<keys.length;k++)assert.ok(compareRecordKeys(keys[k-1],keys[k])<0,'seed '+SEED+' op '+op+' store '+i+': keys strictly ascending at '+k);
      assert.deepEqual(keys,sorted,'seed '+SEED+' op '+op+' store '+i+': keys equal the model');}
    const root=stores[0].s.verifiedRoot();for(const o of stores.slice(1))assert.equal(o.s.verifiedRoot(),root,'seed '+SEED+' op '+op+': verified root');
  };
  for(let op=0;op<OPS;op++){
    // the last 8,000 operations churn 400 keys with larger bodies, so dead bytes pass live ones and the files compact.
    const hot=op>=12000,p=r(),i=Math.floor(r()*(hot?400:KEYS)),key=S(i),full=recordKey('agent',key),size=r()<0.05?3000:Math.floor(r()*(hot?1500:300)),n=Math.floor(r()*1e6);
    let f;
    // growth first (more puts than deletes), then the churn
    const [put,del,get,has]=hot?[0.52,0.64,0.77,0.90]:[0.70,0.74,0.84,0.92];
    if(p<put){f=s=>s.put('agent',key,{k:key,n,pad:'q'.repeat(size)});if(!model.has(full)&&free>0){reused++;free--;}model.set(full,n);}
    else if(p<del){f=s=>s.delete('agent',key);if(model.delete(full)){deletes++;free++;}}
    else if(p<get)f=s=>s.get('agent',key);
    else if(p<has)f=s=>s.has('agent',key);
    else if(p<0.96)f=s=>s.rank(full);
    else f=s=>{s.commit();return null;};
    const results=stores.map(o=>outcome(()=>f(o.s)));
    for(let k=1;k<results.length;k++)assert.equal(results[k],results[0],'seed '+SEED+' op '+op+' store '+k);
    if(op%1000===999)check(op);
  }
  check(OPS);
  const m=stores[0].s.metrics(),c=stores[2].s.cacheCensus();
  ctx.diagnostic('rows '+model.size+' deletes '+deletes+' rows reused '+reused+' parent '+JSON.stringify({compactions:m.workFileCompactions,appended:m.workFileAppendedBytes})+' tiny keys '+JSON.stringify(c.keys));
  assert.ok(model.size>4096&&reused>0&&m.workFileCompactions>0&&c.keys.recycledSlabs>0,'more rows than one segment, reused rows, compactions and recycled key slabs');
  for(const o of stores)o.close();
});
