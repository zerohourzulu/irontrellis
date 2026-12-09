// AT-M43 fix, edition 02 (diagnosis mem52/AT-M43/diag/DIAG.md; review m43-fix-review-01 REVIEW-01.md, verdict AMEND, section 5).
// The stage-3A logical index orders its rows by a salted key, so where each namespace's run falls in the order follows the
// salt. The run that sorts last fills full pages (right-edge fill); every other run splits at the midpoint. At H9b the page
// pool grew with the pages in use, so the memory report's tables figure followed the salt (589,824 bytes apart on AT-M43's
// 48,004-event pair). The fix: an order index made with reserveByEntries (the logical index, entity-runtime.ts) reserves,
// before each insert, 1 + floor(size / minimum) pages, the most any insert order can need; a reserving pool never drops a
// chunk (amendment 1) and raises its reservation only once the slots are held (amendment 2).
// Builder helper (Claude), 24 Nov 2026. Rows (each named "AT-M43: ..."):
//  ORDER-RESERVE  10,000 + 8 rows, the large namespace's tag highest in one index and lowest in the other: the page counts
//                 differ, the bytes and chunks do not; pages within 1 + floor(size / minimum); no fallback page. Control:
//                 without the option (the record store's index) the bytes still follow the layout, as before.
//  CHURN          deletes of the large namespace's oldest rows, then growth, at four tag positions (first, two middle,
//                 last): the bytes after every step and the peak are identical across the positions. Red at H9b, and on
//                 FIX-PROPOSED (an emptied 1- or 4-page chunk dropped while the rest covered the reservation).
//  END-TO-END     one 1,200-refusal history opened twice through openHeldHistoryFacts on a stage-3A ledger, the salt fixed
//                 through LEDGER.orderKeySalt (test seam) so that the refusals run sorts last in one and not in the other:
//                 the logical order index lays out different page counts, facts.memory().tables is equal. Red at H9b (the
//                 order index holds 20,480 against 86,016 bytes, and tables differ), and with reserveByEntries removed from
//                 entity-runtime.ts.
//  PINNED         inserts inside pinPageChunks(): no chunk is added and the reservation does not rise; a page beyond the
//                 slots held is a 4 KiB fallback page, and none is taken while the pages stay within the reservation made
//                 before the frame. Red at H9b (a fallback page within that reservation).
//  RESERVE-FAILURE (added) a reservation whose growth failed (a chunk observer threw) is not recorded: the next reserve
//                 completes it. Red with the reservation set before the growth loop (FIX-PROPOSED's order).
//  CLEAR          clear() resets the reservation: refilled after a clear, the index holds exactly what a new index holds,
//                 step by step. Green at H9b (nothing to reset); red with the reset removed from PageChunkPool.clear().
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {CompactOrderIndex} from '../src/s1/compact-order-index.ts';
import {PageChunkPool,pinPageChunks,unpinPageChunks} from '../src/slab-pool.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {createLocalOwner,openLocalRuntime,keyPairFromPrivateKey,signHashWith} from '../src/index.ts';
import {signerFromKeyPair} from '../src/signer.ts';
import {LEDGER,setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

/** An order key as the logical index makes it: a 3-byte tag, then a 5-byte sequence (the 8 bytes the pages hold). */
const key=(tag,seq)=>{const k=Buffer.alloc(16);k.writeUIntBE(tag,0,3);k.writeUIntBE(seq,3,5);return k;};
const full=()=>0;
/** Eight one-row namespaces with tags 0x200000..0x270000, then the large namespace's rows under bigTag. */
const SMALL=Array.from({length:8},(_,i)=>0x200000+i*0x10000);
const reserving=()=>new CompactOrderIndex(8,{rightEdgeFill:true,reserveByEntries:true});
const chunksOf=idx=>{const c=idx.pageCensus();return {allocatedBytes:idx.allocatedBytes,chunks:c.chunks,capacity:c.capacity,fallbackBytes:c.fallbackBytes};};
const bound=idx=>1+Math.floor(idx.size/idx.minimum);

test('AT-M43: ORDER-RESERVE: chunk bytes are equal whichever namespace tag is highest (10,000 + 8 rows); without the option they still follow the layout',()=>{
  const build=(bigTag,options)=>{const idx=new CompactOrderIndex(8,options);let seq=0;
    for(const tag of SMALL)idx.insert(key(tag,seq++),seq,full);
    for(let i=0;i<10000;i++)idx.insert(key(bigTag,seq++),seq,full);return idx;};
  const opt={rightEdgeFill:true,reserveByEntries:true};
  const notLast=build(0x100000,opt),last=build(0xf00000,opt);
  assert.notEqual(notLast.pageCount,last.pageCount,'precondition: the two orders lay out different page counts');
  assert.equal(last.allocatedBytes,notLast.allocatedBytes,'tables bytes must not follow the salt');
  assert.deepEqual(chunksOf(last),chunksOf(notLast),'the same chunks');
  for(const idx of [last,notLast]){assert.ok(idx.pageCount<=bound(idx),'pages within 1 + floor(size / minimum): '+idx.pageCount);assert.equal(idx.pageCensus().fallbackBytes,0);idx.clear();}
  // control: the option is opt-in; an index without it (the record store's) keeps its layout-following chunks.
  const plainNotLast=build(0x100000,{rightEdgeFill:true}),plainLast=build(0xf00000,{rightEdgeFill:true});
  assert.notEqual(plainLast.allocatedBytes,plainNotLast.allocatedBytes,'without reserveByEntries the bytes follow the layout, as before');
  plainLast.clear();plainNotLast.clear();
});

test('AT-M43: CHURN: deletes then growth give the same bytes, step by step and at the peak, at every tag position',()=>{
  // (rows, oldest rows deleted, rows added after): cases where an emptied small chunk dropped in some layouts only.
  const CASES=[[1768,1335,2660],[1417,867,463],[2401,1290,2865],[1153,665,2320]];
  const POSITIONS=[0x100000,0x218000,0x258000,0xf00000];
  for(const [rows,deletes,more] of CASES){
    const runs=POSITIONS.map(bigTag=>{
      const idx=reserving(),big=[],trace=[];let seq=0,peak=0;
      const step=()=>{const c=chunksOf(idx);peak=Math.max(peak,c.allocatedBytes);trace.push(c.allocatedBytes);
        assert.ok(idx.pageCount<=bound(idx),'pages within the bound');assert.equal(c.fallbackBytes,0);};
      for(const tag of SMALL){idx.insert(key(tag,seq++),seq,full);step();}
      for(let i=0;i<rows;i++){const k=key(bigTag,seq++);idx.insert(k,seq,full);big.push(k);step();}
      for(let i=0;i<deletes;i++){assert.notEqual(idx.delete(big.shift(),full),undefined);step();}
      for(let i=0;i<more;i++){const k=key(bigTag,seq++);idx.insert(k,seq,full);big.push(k);step();}
      const out={trace,peak,final:chunksOf(idx),pageCount:idx.pageCount};idx.clear();return out;
    });
    const label='case '+[rows,deletes,more].join('/');
    assert.ok(new Set(runs.map(r=>r.pageCount)).size>1,label+': precondition: the tag positions lay out different page counts');
    for(const r of runs.slice(1)){
      assert.deepEqual(r.final,runs[0].final,label+': the same chunks at the end');
      assert.equal(r.peak,runs[0].peak,label+': the same peak');
      assert.deepEqual(r.trace,runs[0].trace,label+': the same bytes after every insert and delete');
    }
  }
});

// ---- END-TO-END: the logical index of a held history, through the real open ----
const NAMES=['refusals','["five","agentCredentials/members","a"]','["five","agentSessions/members","a"]','["five","principal"]','["five","agent"]','["five","session"]','["five","credentialKeys"]','["five","agentCredentials"]','["five","agentSessions"]'];
const tagOf=(salt,name)=>createHash('sha256').update(salt).update(JSON.stringify(name)).digest().subarray(0,3).toString('hex');
const refusalsLast=salt=>[...NAMES].sort((a,b)=>tagOf(salt,a)<tagOf(salt,b)?-1:1).at(-1)==='refusals';
/** Salts from the diagnosis (scripts/tags.mjs): with the first the refusals run sorts last, with the second it does not. */
const SALT_LAST=Buffer.from('b0ebd261e9fd5c243c432503426fdac9','hex'),SALT_MIDDLE=Buffer.from('ec8c09788d8115dbc8d56715c3fe6171','hex');
const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'at-m43-'))));fs.chmodSync(d,0o700);return d;};
/** The AT-M43 refusal history (bundle scripts/gen-history.mjs, family refusal), small: genesis, one agent, its runtime
 * session, then n REQUEST_REFUSED events, written and signed by the release's own writer with fixed test keys and clock. */
async function refusalHistory(n){
  const seed=x=>'0x'+x.toString(16).padStart(64,'0');
  const OWNER=keyPairFromPrivateKey('ed25519','owner:1',seed(0x1001)),NEXT=keyPairFromPrivateKey('ed25519','owner:2',seed(0x1102)),AGENT=keyPairFromPrivateKey('ed25519','key:a',seed(0x2101));
  const clock={t:100};let counter=0;const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,domain:{protocol:'irontrellis',version:'2',deploymentId:'at-m43'},owner:'operations',controller:'operator',now:()=>clock.t,ids:()=>'at-m43:'+(counter+=1),
    signer:signerFromKeyPair(OWNER),nextSigner:signerFromKeyPair(NEXT),witness:false,refusalPolicy:{coalesceMs:0,maxPerMinute:1_000_000}};
  const owner=await createLocalOwner(config);
  await owner.createAgent({id:'a'});
  await owner.admitRuntime({session:'session:a',agent:'a',epoch:1,key:'key:a',credential:AGENT.credential,expiresAt:9_000_000_000});
  const runtime=openLocalRuntime({...config,session:'session:a',signHash:signHashWith(AGENT)});
  for(let i=0;i<n;i++){clock.t=1000+i;await runtime.recordRefusal({refusalId:'rf'+i,request:{actorId:'a',action:'act'+i,resource:'res'+i,claimedAt:clock.t}});}
  runtime.close?.();owner.close?.();
  return historyFile;
}
/** One bounded open on a stage-3A ledger with the order salt fixed; the logical order index is found by its shape (8-byte
 * prefix, right-edge fill) as it takes its rows. */
function openWithSalt(historyFile,salt){
  const saved={...LEDGER},drawn=[],orders=new Set(),insert=CompactOrderIndex.prototype.insert;
  CompactOrderIndex.prototype.insert=function(...args){if(this.prefixBytes===8&&this.rightEdgeFill)orders.add(this);return insert.apply(this,args);};
  setLedgerSeamsForTests({...saved,orderKeySalt:value=>{drawn.push(value);return Uint8Array.from(salt);}});
  const ledger=new OwnerMemoryLedger({stage3A:true}),fd=fs.openSync(historyFile,'r');let facts;
  try{
    facts=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),memoryLedger:ledger});
    assert.equal(facts.kind,'FORMAT2');
    const order=[...orders].sort((a,b)=>b.size-a.size)[0];
    return {tables:facts.memory().tables,salts:drawn.length,orderSize:order?.size,orderPages:order?.pageCount,orderBytes:order?.allocatedBytes};
  }finally{
    CompactOrderIndex.prototype.insert=insert;setLedgerSeamsForTests(saved);
    try{facts?.close();}finally{try{ledger.close();}finally{fs.closeSync(fd);}}
  }
}

test('AT-M43: END-TO-END: the same history opened with two salts (refusals last, refusals not last) reports equal memory().tables',async t=>{
  assert.ok(refusalsLast(SALT_LAST)&&!refusalsLast(SALT_MIDDLE),'precondition: the salts put the refusals run last and not last');
  const t0=Date.now(),historyFile=await refusalHistory(1200),t1=Date.now();
  const last=openWithSalt(historyFile,SALT_LAST),middle=openWithSalt(historyFile,SALT_MIDDLE);
  t.diagnostic('refusals last: '+JSON.stringify(last)+'; refusals not last: '+JSON.stringify(middle)+'; history '+(t1-t0)+' ms, two opens '+(Date.now()-t1)+' ms');
  assert.ok(last.salts>=1&&middle.salts>=1,'the seam fixed the logical index salt');
  assert.equal(last.orderSize,middle.orderSize,'the same rows');assert.ok(last.orderSize>1200);
  assert.notEqual(last.orderPages,middle.orderPages,'precondition: the two salts lay out different page counts: '+last.orderPages+' and '+middle.orderPages);
  assert.equal(last.tables,middle.tables,'memory().tables must not follow the salt');
  assert.equal(last.orderBytes,middle.orderBytes,'the logical order index holds the same chunks');
});

test('AT-M43: PINNED: inserts inside pinPageChunks() add no chunk; a fallback page is taken only past the slots held, none within the reservation made before the frame',()=>{
  const idx=reserving();let seq=0;
  for(const tag of SMALL)idx.insert(key(tag,seq++),seq,full);
  for(let i=0;i<850;i++)idx.insert(key(0xf00000,seq++),seq,full);
  const reserved=bound(idx),atPin=chunksOf(idx);
  assert.ok(reserved>idx.pageCount,'precondition: the reservation ('+reserved+' pages) is beyond the '+idx.pageCount+' pages in use');
  pinPageChunks();
  let fallbacks=0;
  try{
    while(idx.pageCount<atPin.capacity+2){
      idx.insert(key(0xf00000,seq++),seq,full);const now=chunksOf(idx);
      if(idx.pageCount<=reserved)assert.equal(now.fallbackBytes,0,'no fallback page within the reservation made before the frame ('+idx.pageCount+' pages)');
      assert.equal(now.chunks,atPin.chunks,'no chunk added inside the frame');assert.equal(now.capacity,atPin.capacity);
      assert.equal(now.fallbackBytes,4096*Math.max(0,idx.pageCount-atPin.capacity),'a fallback page for each page past the slots held');
      fallbacks=now.fallbackBytes/4096;
    }
  }finally{unpinPageChunks();}
  assert.equal(fallbacks,2,'the frame went two pages past the slots held');
  idx.insert(key(0xf00000,seq++),seq,full);
  assert.ok(chunksOf(idx).chunks>atPin.chunks,'after the frame the next insert reserves again');
  idx.clear();
});

test('AT-M43: RESERVE-FAILURE: a reservation whose growth failed is not recorded; the next reserve completes it',()=>{
  let calls=0;const pool=new PageChunkPool(()=>{if(++calls===2)throw new Error('OBSERVER_FAILED');});
  assert.throws(()=>pool.reserve(30),/OBSERVER_FAILED/,'the second chunk\'s observer fails');
  assert.ok(pool.census().capacity<30,'precondition: the growth stopped short of the reservation');
  pool.reserve(30);
  assert.ok(pool.census().capacity>=30,'the next reserve of the same size completes the slots: '+pool.census().capacity);
  const chunks=pool.census().chunks,pages=[];for(let i=0;i<30;i++)pages.push(pool.allocate());
  assert.equal(pool.census().chunks,chunks,'30 pages fit the slots held');
  for(const page of pages)page.release();pool.close();
});

test('AT-M43: CLEAR: clear() resets the reservation; refilled, the index holds what a new index holds, step by step',()=>{
  const used=reserving(),fresh=reserving();let seq=0;
  for(const tag of SMALL)used.insert(key(tag,seq++),seq,full);
  for(let i=0;i<10000;i++)used.insert(key(0xf00000,seq++),seq,full);
  assert.ok(chunksOf(used).chunks>1,'precondition: several chunks held before the clear');
  used.clear();
  assert.deepEqual(chunksOf(used),{allocatedBytes:0,chunks:0,capacity:0,fallbackBytes:0},'nothing held after the clear');
  for(let i=0;i<2000;i++){const k=key(0xf00000,i);used.insert(k,i,full);fresh.insert(k,i,full);
    assert.deepEqual(chunksOf(used),chunksOf(fresh),'row '+i+': the same chunks as a new index');}
  used.clear();fresh.clear();
});
