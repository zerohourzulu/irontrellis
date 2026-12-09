// MEM-01 3B commit S4 (3B note 01 §2.2-§2.6, §5 row S4; RULINGS-09): the page storage of CompactOrderIndex, SelectorIndex
// and PagedLogicalRows moved onto P chunks (core/slab-pool.ts PageChunkPool: one 4,096-byte class per index instance,
// chunks of 1, then 4, then 16 pages, then 16; a chunk drops when all its pages are free; restart at 1 page on clear()).
// Rows:
//  GOLD   per index class, a seeded workload against an independent reference: every answer, every enumeration (also one
//         suspended across deletes and re-adds that empty and merge pages), the page counts and the non-resource
//         metrics, and on ledgers the non-resource counts (scopes observed, deepest nesting, text bound peak, temporary
//         providers peak, work-file values), pinned at the parent 4aac09b: the move changes no output byte and no count
//         (D42). These are the S4 part of B11 ("lists and range starts equal head"; ASCII, non-BMP, tied 24-byte
//         prefixes, lengths 4,095/4,096/4,097, ascending and random inserts and deletes, enumeration during delete and
//         re-add). B11's "ascending pages at least 90% occupied" is R09's right-edge fill (commit 13); S4 keeps the
//         midpoint split, so it is not asserted here.
//  CHUNK  (S4 only) every live page is a page of the index's own P chunks or a counted fallback; chunk capacities follow
//         1, 4, 16, 16; full chunks are at most floor(live pages / 16) + 2; allocatedBytes equals the pool census; on a
//         ledger with the index registered, the owned 'tables' bytes equal the census (D40-S4-1, D40-S4-2).
//  PIN    (S4 only) a stable read frame pins every page pool: a page release that empties a chunk inside the frame
//         leaves the chunk in place until the frame ends (no OWNER_LEDGER_STABLE_BACKING_CHANGED, the parent's outcome
//         for a page release inside a frame); growth inside a frame is one counted 4 KiB fallback page, never a chunk;
//         clear() inside a frame retires the pages at once and drops the chunks after the frame.
//  CURSOR (S4 only) a page released while an enumeration is suspended keeps its bytes for that enumeration (a private
//         copy), as the parent's page object did; the pool slot itself is poisoned in the test build and reused.
//  VERSION (S4 only) each index class moves its version with every change of its chunk set, at every capture (the chunk a
//         SelectorIndex redistribution adds inside its provider scope; a PagedLogicalRows close inside a frame, whose
//         chunks drop after it).
// Red on the parent (commit message): the S4-only rows fail there for their stated reasons (no pageCensus, no page pin,
// pages that are stores of their own); the GOLD rows pass on the parent by design (they are its literal).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CompactOrderIndex} from '../src/s1/compact-order-index.ts';
import {SelectorIndex} from '../src/selector-index.ts';
import {PagedLogicalRows} from '../src/paged-logical-rows.ts';
import {withNativeOwner} from '../src/native-buffer-owner.ts';
import * as slab from '../src/slab-pool.ts';
import {LEDGER} from './support/seams-live.mjs';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_GOLDACL = process.platform === "win32" && "the pinned figures are Linux figures; on Windows each new work-file folder adds the ACL-note scopes and bytes of f21 section 3A";

const PAGE=4096;
const PRINT=process.env.SLAB_PAGES_PRINT_GOLD==='1';
const S4={skip:PRINT};
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-slab-pages-')));
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
const sha=(...parts)=>{const h=createHash('sha256');for(const p of parts)h.update(typeof p==='string'?p:Buffer.from(p.buffer,p.byteOffset,p.byteLength));return h.digest('hex');};
const LEDGERS={'stage-3A':()=>new OwnerMemoryLedger({stage3A:true}),'option-off':()=>new OwnerMemoryLedger()};
/** 3B commit 4: on a stage-3A ledger each seal sweep (RETIRE when a written work file is released) shows its scratch in
 * one scope of its own; those scopes are taken out of the count and named (sealScopes), and the deepest nesting is at
 * least 1 once one ran. Everything else is compared with the parent's pin as before. */
const counts=l=>{const s=l.snapshot(),seal=typeof l.sealCensus==='function'?l.sealCensus():{tracked:false},sealScopes=seal.tracked?seal.sweepScopes??0:0;
  return {scopes:s.scratchScopesObserved-sealScopes,deepest:sealScopes!==0&&s.maxConcurrentScratchScopes===1?'seal:1':s.maxConcurrentScratchScopes,textPeak:s.textUtf16UpperBoundBytesPeak,temporaryPeak:s.temporaryProvidersPeak,workFiles:l.workFileInputs().values};};
function checkGold(key,got){if(PRINT){console.log('GOLD '+JSON.stringify([key,got]));return;}
  // a 'seal:1' deepest (only seal sweeps reached depth 1) matches a pinned 0 or 1
  if(got?.counts?.deepest==='seal:1'){const want=GOLD[key]?.counts?.deepest;assert.ok(want===0||want===1,key+': deepest '+want);got={...got,counts:{...got.counts,deepest:want}};}
  assert.deepEqual(got,GOLD[key],key);}
/** The logical page count: S4 names it; at the parent every page was one 4,096-byte store. */
const pagesOf=x=>x.pageCount??x.allocatedBytes/PAGE;
/** CHUNK (S4 only): the pool census against the index's own figures. */
function checkChunks(x,label,extraBytes=0){
  if(PRINT)return;
  const c=x.pageCensus(),live=pagesOf(x);
  assert.equal(c.liveSlots+c.liveFallbacks,live,label+': every live page is a chunk page or a counted fallback');
  const caps=c.stores.map(s=>s.capacity);
  assert.ok(caps.every(n=>n===1||n===4||n===16),label+': chunk capacities '+caps);
  assert.ok(caps.filter(n=>n===1).length<=1&&caps.filter(n=>n===4).length<=1,label+': one 1-page and one 4-page chunk at most: '+caps);
  const first16=caps.indexOf(16);if(first16>=0)assert.ok(caps.slice(first16).every(n=>n===16),label+': 16-page chunks come last: '+caps);
  const full=c.stores.filter(s=>s.liveSlots===s.capacity).length;
  assert.ok(full<=Math.floor(live/16)+2,label+': '+full+' full chunks for '+live+' live pages');
  assert.equal(x.allocatedBytes,c.allocatedBytes+extraBytes,label+': allocatedBytes is the census (whole chunks and fallbacks)');
  assert.equal(c.allocatedBytes,c.chunkBytes+c.fallbackBytes+c.pendingDropBytes,label+': census bytes');
}

// ---------- CompactOrderIndex ----------
/** Keys: ascending, random ASCII, non-BMP, a tied 24-byte prefix, and lengths 4,095/4,096/4,097. */
function keyMaker(r){return ()=>{const n=Math.floor(r()*10);
  if(n===0)return Buffer.from('p'.repeat(24)+String(Math.floor(r()*400)));
  if(n===1)return Buffer.from('😀'.repeat(1+Math.floor(r()*7))+'q'+Math.floor(r()*50));
  if(n===2){const len=[4095,4096,4097][Math.floor(r()*3)];return Buffer.concat([Buffer.alloc(len-1,'L'),Buffer.from([65+Math.floor(r()*20)])]);}
  return Buffer.from('k:'+Math.floor(r()*3000));};}
function coiRun(prefixBytes,seed){
  const idx=new CompactOrderIndex(prefixBytes),r=rng(seed),keys=[],live=new Map(),log=[];
  const full=(row,key)=>Buffer.compare(keys[row],key);
  const add=key=>{const id=key.toString('latin1');if(live.has(id)){log.push(['dup',idx.find(key,full)]);assert.throws(()=>idx.insert(key,99999,full),/DUPLICATE_COMPACT_INDEX_KEY/);return;}const row=keys.length;keys.push(key);idx.insert(key,row,full);live.set(id,row);};
  const del=key=>{const got=idx.delete(key,full),id=key.toString('latin1');assert.equal(got,live.get(id));live.delete(id);log.push(['del',got??null]);};
  const sortedRows=()=>[...live.values()].sort((a,b)=>Buffer.compare(keys[a],keys[b]));
  for(let i=0;i<2600;i++)add(Buffer.from('asc:'+String(i).padStart(6,'0')));
  log.push(['pages after ascending',pagesOf(idx)]);
  const next=keyMaker(r);
  for(let i=0;i<9000;i++){const op=r(),key=next();
    if(op<0.45)add(key);else if(op<0.7)del(key);
    else if(op<0.85){const row=idx.find(key,full);assert.equal(row,live.get(key.toString('latin1')));log.push(['find',row??null]);}
    else if(op<0.93){const rank=idx.rank(key,full);log.push(['rank',rank]);}
    else{const rows=[...take(idx.rowsFrom(key,full,r()<0.5),12)];log.push(['from',rows]);}
    if(i%1500===1499){const all=[...idx.rows()];assert.deepEqual(all,sortedRows());log.push(['rows',sha(JSON.stringify(all)),pagesOf(idx),idx.size]);}}
  // Enumeration suspended across deletes and re-adds that empty and merge pages.
  const cursor=idx.rows(),seen=open(cursor,300);
  const victims=sortedRows().slice(150,1400);for(const row of victims)del(keys[row]);
  for(let i=0;i<500;i++)add(Buffer.from('re:'+String(i).padStart(5,'0')));
  for(const row of victims.slice(0,300))add(Buffer.from(keys[row]));
  seen.push(...cursor);log.push(['cursor',sha(JSON.stringify(seen)),seen.length]);
  const from=idx.rowsFrom(Buffer.from('k:1'),full,true),fromSeen=open(from,40);
  for(const row of sortedRows().slice(0,900))del(keys[row]);
  fromSeen.push(...from);log.push(['from cursor',sha(JSON.stringify(fromSeen)),fromSeen.length]);
  assert.deepEqual([...idx.rows()],sortedRows());log.push(['final',pagesOf(idx),idx.size]);
  checkChunks(idx,'CompactOrderIndex '+prefixBytes);
  idx.clear();live.clear();log.push(['cleared',pagesOf(idx),idx.size]);
  for(let i=0;i<300;i++)add(Buffer.from('after:'+String(Math.floor(r()*1e6)).padStart(7,'0')+':'+i));
  assert.deepEqual([...idx.rows()],sortedRows());log.push(['after clear',pagesOf(idx),idx.size]);
  if(!PRINT){checkChunks(idx,'CompactOrderIndex after clear');assert.deepEqual(idx.pageCensus().stores.map(s=>s.capacity)[0],1,'P restarts at 1 page after clear()');}
  return {digest:sha(JSON.stringify(log),JSON.stringify([...idx.rows()])),pages:pagesOf(idx),size:idx.size};
}
function* take(it,n){if(n<=0)return;for(const x of it){yield x;if(--n===0)return;}}
/** The first n values of an iterator, leaving it open (suspended) for later. */
function open(it,n){const out=[];for(let i=0;i<n;i++){const x=it.next();if(x.done)break;out.push(x.value);}return out;}

// ---------- SelectorIndex ----------
/** colliding: every key sharing its first byte has the same selector hash (the full comparator decides). */
function selRun(make,colliding,seed){
  const l=make?.(),hash=colliding?key=>createHash('sha256').update(key.subarray(0,1)).digest().subarray(0,16):undefined;
  const s=new SelectorIndex(hash,l),r=rng(seed),keys=[],live=new Map(),log=[];
  if(l)l.registerCounted('lookup',()=>s.privateMemoryBuffers(),()=>s.memoryBackingVersion,'tables');
  const full=(row,key)=>Buffer.compare(keys[row],key);
  const add=key=>{const id=key.toString('latin1');if(live.has(id))return;const row=keys.length;keys.push(key);s.insert(key,row,full);live.set(id,row);};
  const del=key=>{const got=s.delete(key,full),id=key.toString('latin1');assert.equal(got,live.get(id));live.delete(id);log.push(['del',got??null]);};
  const metrics=()=>{const m=s.metrics();return [m.size,m.pages,m.minimumOccupancy];};
  for(let i=0;i<5200;i++)add(Buffer.from(String.fromCharCode(97+i%13)+':'+i));
  log.push(['grown',metrics()]);
  const next=keyMaker(r);
  for(let i=0;i<7000;i++){const op=r(),key=r()<0.5?next():Buffer.from(String.fromCharCode(97+Math.floor(r()*13))+':'+Math.floor(r()*6000));
    if(op<0.35)add(key);else if(op<0.75)del(key);else{const row=s.find(key,full);assert.equal(row,live.get(key.toString('latin1')));log.push(['find',row??null]);}
    if(i%1000===999)log.push(['metrics',metrics()]);}
  for(const [id,row] of live)assert.equal(s.find(Buffer.from(id,'latin1'),full),row);
  log.push(['final',metrics()]);
  checkChunks(s,'SelectorIndex');
  if(l&&!PRINT){const c=s.pageCensus();assert.equal(l.classifiedBacking().totals.tables,c.allocatedBytes,'D40-S4-2: owned tables bytes are whole chunks (census)');}
  s.clear();live.clear();log.push(['cleared',metrics()]);for(let i=0;i<500;i++)add(Buffer.from('z'+i));log.push(['refilled',metrics()]);
  if(!PRINT)checkChunks(s,'SelectorIndex after clear');
  const out={digest:sha(JSON.stringify(log))};if(l){out.counts=counts(l);l.close();}return out;
}

// ---------- PagedLogicalRows ----------
function plrRun(make,seed){
  const l=make?.(),rows=new PagedLogicalRows(temp(),l),r=rng(seed),ref=[],log=[];
  if(l)l.registerCounted('rows',()=>rows.buffers(),()=>rows.memoryBackingVersion,'tables');
  const value=i=>({offset:i*7,bytes:1+(i%900),sha256:createHash('sha256').update(String(i)).digest('hex'),sequence:i});
  const n=50000;
  for(let i=0;i<n;i++){if(i%997===996){assert.equal(rows.appendVacant(),i);ref.push(undefined);continue;}rows.set(i,value(i));ref.push(value(i));}
  log.push(['grown',rows.length,rows.activeCount,rows.metrics().segments]);
  for(let i=0;i<6000;i++){const row=Math.floor(r()*n),op=r();
    if(op<0.3){const v=value(n+i);rows.set(row,v);ref[row]=v;}
    else if(op<0.5){const ok=rows.delete(row);assert.equal(ok,ref[row]!==undefined);ref[row]=undefined;}
    else assert.deepEqual(rows.get(row),ref[row]);}
  const all=Array.from({length:rows.length},(_,i)=>rows.get(i));all.forEach((v,i)=>assert.deepEqual(v,ref[i]));
  const m=rows.metrics();log.push(['final',m.descriptorHighwater,m.logicalActiveRows,m.segments,m.closed]);
  if(!PRINT){const scratch=PAGE;checkChunks({pageCount:m.segments,allocatedBytes:rows.allocatedBytes,pageCensus:()=>rows.pageCensus()},'PagedLogicalRows',scratch);
    assert.deepEqual(rows.pageCensus().stores.map(s=>s.capacity),[1,4,16].slice(0,rows.pageCensus().chunks),'hash pages: chunks of 1, 4, 16');
    if(l)assert.equal(l.classifiedBacking().totals.tables,rows.pageCensus().allocatedBytes+scratch,'D40-S4-2: owned tables bytes are whole chunks plus the read buffer');}
  const digest=sha(JSON.stringify(log),JSON.stringify(all),rows.file.read(0,rows.file.length));
  rows.close();log.push(['closed',rows.metrics().closed]);
  if(!PRINT)assert.equal(rows.pageCensus().chunks,0,'close drops every chunk');
  const out={digest};if(l){out.counts=counts(l);l.close();}return out;
}

const GOLD={
 // Pinned at 4aac09b (the parent of S4) with SLAB_PAGES_PRINT_GOLD=1, plain and dense (identical).
 "compact-order-index 24":{"digest":"c3ad86fb0b331108f9de80c043a8dfa10fe74396504be827b48c2ff8355596f7","pages":4,"size":300},
 "compact-order-index 8":{"digest":"b5298235ff4768bb8f0eb5899ec8405e1280f3d7b2e831cc21683ab12940b5b7","pages":1,"size":300},
 "selector-index no ledger":{"digest":"67dc85d9ffd1407c4d71a3c32cffdbf82be8559cc4ab748cc87e7bd2fbd62599"},
 "selector-index colliding":{"digest":"f7dfbe81fadfa9735741e0bc058cb2c294e485d8f9d34d6746814aed9a300af4"},
 // Round 7 keeps the selector digest in its own registered slot.
 "selector-index stage-3A":{"digest":"99c33d6780ef961e7f99f9953c7704070fb048c5f1e21b8ffafc42e836729e9a","counts":{"scopes":275,"deepest":1,"textPeak":0,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":0,"workFileLength":0}}},
 "selector-index option-off":{"digest":"99c33d6780ef961e7f99f9953c7704070fb048c5f1e21b8ffafc42e836729e9a","counts":{"scopes":275,"deepest":1,"textPeak":0,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":0,"workFileLength":0}}},
 "paged-logical-rows stage-3A":{"digest":"54876f6de14d03ecc0884efb61194e4b60f2063fb20ffadef21c4b3087aaea79","counts":{"scopes":783,"deepest":2,"textPeak":0,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":3203072,"workFileLength":0}}},
 "paged-logical-rows option-off":{"digest":"54876f6de14d03ecc0884efb61194e4b60f2063fb20ffadef21c4b3087aaea79","counts":{"scopes":0,"deepest":0,"textPeak":0,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":3203072,"workFileLength":0}}},
};

for(const p of [24,8])test('GOLD CompactOrderIndex prefix '+p+': reference-equal answers and enumerations, page counts, as at the parent',()=>{checkGold('compact-order-index '+p,coiRun(p,p===24?41:43));});
test('GOLD SelectorIndex without a ledger, default and colliding selector hashes: reference-equal, page counts and occupancy as at the parent',()=>{checkGold('selector-index no ledger',selRun(undefined,false,47));checkGold('selector-index colliding',selRun(undefined,true,53));});
for(const [name,make] of Object.entries(LEDGERS)){
  test('GOLD SelectorIndex '+name+' (registered, counted): reference-equal, ledger counts as at the parent',()=>{checkGold('selector-index '+name,selRun(make,true,59));});
  test('GOLD PagedLogicalRows '+name+' (registered, counted): every row, the file bytes and the metrics as at the parent',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},()=>{checkGold('paged-logical-rows '+name,plrRun(make,61));});
}

// ---------- PIN (S4 only) ----------
const changed=e=>e instanceof Error&&e.message==='OWNER_LEDGER_STABLE_BACKING_CHANGED';
const released=e=>e instanceof Error&&e.message==='SLAB_SLOT_RELEASED';
/** An index on its own key table, optionally registered on a ledger as the entity runtime registers its indexes. */
function orderIndex(l){const idx=new CompactOrderIndex(24),keys=[],full=(row,key)=>Buffer.compare(keys[row],key);
  if(l){l.registerCounted('order',()=>idx.privateMemoryBuffers(),()=>idx.memoryBackingVersion,'tables');l.sample();}
  const add=k=>{const key=Buffer.from(k);keys.push(key);idx.insert(key,keys.length-1,full);},del=k=>idx.delete(Buffer.from(k),full);
  return {idx,add,del,keys};}
for(const [name,make] of Object.entries(LEDGERS)){
  test('PIN '+name+': a page release that empties its chunk inside a stable frame leaves the chunk until the frame ends; no OWNER_LEDGER_STABLE_BACKING_CHANGED (the parent refused)',S4,()=>{
    const l=make(),{idx,add,del}=orderIndex(l);add('only');l.sample();
    const before=idx.pageCensus(),version=idx.memoryBackingVersion;assert.equal(before.chunks,1);
    l.withStableBacking(()=>{assert.equal(del('only'),0);const c=idx.pageCensus();assert.equal(c.chunks,1,'pinned: the empty chunk stays');assert.equal(c.liveSlots,0);});
    assert.equal(idx.pageCensus().chunks,0,'dropped once the frame ended');assert.ok(idx.memoryBackingVersion>version);
    assert.equal(l.sample().trackedOwnedBackingBytes,0);l.close();
  });
  test('PIN '+name+': growth of a registered index inside a frame is one counted 4 KiB fallback page, never a chunk; the owned set still grows, so the frame ends OWNER_LEDGER_STABLE_BACKING_CHANGED as at the parent',S4,()=>{
    const l=make(),{idx,add}=orderIndex(l);
    assert.throws(()=>l.withStableBacking(()=>add('first')),changed);
    const c=idx.pageCensus();assert.equal(c.chunks,0);assert.equal(c.pinnedFallbackCount,1);assert.equal(c.liveFallbacks,1);assert.equal(c.fallbackBytes,PAGE);
    assert.equal(idx.allocatedBytes,PAGE);assert.equal(l.classifiedBacking().totals.tables,PAGE,'the fallback page is counted');l.close();
  });
}
test('PIN: growth of an unregistered index inside a frame is a counted fallback page; after the frame it stays its page, the next growth is a 1-page chunk, and the fallback drops when its page is released',S4,()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),{idx,add,del}=orderIndex(undefined);
  l.withStableBacking(()=>add('a'));
  let c=idx.pageCensus();assert.equal(c.chunks,0);assert.equal(c.pinnedFallbackCount,1);assert.equal(c.liveFallbacks,1);
  for(let i=0;i<200;i++)add('b'+String(i).padStart(4,'0'));
  c=idx.pageCensus();assert.deepEqual(c.stores.map(s=>s.capacity),[1],'the fallback did not advance the growth sequence');assert.equal(c.liveFallbacks,1);
  assert.equal(del('a'),0);for(let i=0;i<60;i++)del('b'+String(i).padStart(4,'0'));
  c=idx.pageCensus();assert.equal(c.liveSlots+c.liveFallbacks,idx.pageCount);
  for(let i=60;i<200;i++)del('b'+String(i).padStart(4,'0'));
  c=idx.pageCensus();assert.equal(c.chunks+c.liveFallbacks,0,'every store dropped');assert.equal(c.fallbackBytes,0);assert.equal(idx.allocatedBytes,0);l.close();
});
test('PIN pool: an emptied chunk and an emptied fallback page wait for the last unpin; an empty chunk stays usable meanwhile; the index callback moves with the store set',S4,()=>{
  let calls=0;const p=new slab.PageChunkPool(()=>calls++);
  const a=p.allocate(),v0=p.memoryBackingVersion;assert.equal(calls,1);
  slab.pinPageChunks();slab.pinPageChunks();
  a.release();assert.equal(p.census().chunks,1);assert.equal(p.memoryBackingVersion,v0);
  const again=p.allocate();assert.equal(again.view.buffer.byteLength,PAGE,'the empty 1-page chunk is reused while pinned');assert.equal(p.census().pinnedFallbackCount,0);
  const extra=p.allocate();assert.equal(extra.view.byteOffset,0);assert.equal(extra.view.buffer.byteLength,PAGE);assert.equal(p.census().pinnedFallbackCount,1,'growth while pinned is a fallback page');assert.equal(p.census().chunks,1);assert.equal(calls,2,'the fallback page is a new store');
  again.release();extra.release();assert.equal(p.census().chunks,1);assert.equal(p.census().fallbackBytes,PAGE,'the emptied fallback waits too');
  slab.unpinPageChunks();assert.equal(p.census().chunks,1,'still pinned once');
  slab.unpinPageChunks();const c=p.census();assert.equal(c.chunks,0);assert.equal(c.fallbackBytes,0);assert.equal(calls,4,'one callback per store dropped');
  assert.equal(p.allocate().view.buffer.byteLength,4*PAGE,'natural drops keep the growth sequence (1, then 4)');
  assert.throws(()=>slab.unpinPageChunks(),{message:'SLAB_POOL_PIN'});
});
test('PIN pool: clear() inside a frame retires every page at once (refused, poisoned in the test build), keeps the stores and their order until the last unpin, then drops them; the next chunk is 1 page',S4,()=>{
  let calls=0;const p=new slab.PageChunkPool(()=>calls++);const pages=Array.from({length:6},()=>p.allocate());pages[0].view.fill(7);
  const stores=[...p.privateMemoryBuffers()],version=p.memoryBackingVersion,kept=pages[0].view;
  slab.pinPageChunks();
  p.clear();
  assert.throws(()=>pages[0].assertLive(),released);assert.ok(kept.equals(Buffer.alloc(PAGE,0xa5)),'poisoned at once');
  assert.deepEqual([...p.privateMemoryBuffers()],stores,'same stores, same order');assert.equal(p.memoryBackingVersion,version);
  assert.equal(p.census().pendingDropBytes,stores.reduce((n,b)=>n+b.length,0));
  const inside=p.allocate();assert.equal(inside.view.buffer.byteLength,PAGE);assert.equal(p.census().pinnedFallbackCount,1);
  slab.unpinPageChunks();
  assert.deepEqual([...p.privateMemoryBuffers()].map(b=>b.length),[PAGE],'only the fallback page is left');assert.equal(p.memoryBackingVersion,version+stores.length+1);
  inside.release();assert.equal(p.allocatedBytes,0);
  assert.equal(p.allocate().view.buffer.byteLength,PAGE,'restart at 1 page after clear()');
});
test('PIN stage-3A: an index cleared inside a frame (SourceIntentIndex.close clears its lookup) passes the exit check; its chunks drop after the frame',S4,()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),{idx,add}=orderIndex(l);for(let i=0;i<500;i++)add('k'+i);l.sample();
  const chunks=idx.pageCensus().chunks;assert.ok(chunks>=2);
  l.withStableBacking(()=>{idx.clear();assert.equal(idx.pageCensus().chunks,0);assert.ok(idx.pageCensus().pendingDropBytes>0);});
  assert.equal(idx.allocatedBytes,0);assert.equal(l.sample().trackedOwnedBackingBytes,0);l.close();
});

// ---------- CURSOR (S4 only) ----------
test('CURSOR: pages released while a rows() cursor is suspended (clear) keep their bytes for the cursor; new pages reuse nothing it reads',S4,()=>{
  const {idx,add}=orderIndex(undefined);for(let i=0;i<700;i++)add('c'+String(i).padStart(4,'0'));
  const expected=[...idx.rows()],cursor=idx.rows(),seen=open(cursor,10);
  idx.clear();for(let i=0;i<700;i++)add('d'+String(i).padStart(4,'0'));
  seen.push(...cursor);assert.deepEqual(seen,expected,'the cursor reads the pages as they were');
});
test('CURSOR: a page that a merge releases under a suspended rows() cursor keeps its bytes for the cursor, while its pool slot is reused by the next page',S4,()=>{
  const {idx,add,del}=orderIndex(undefined),key=i=>'m'+String(i).padStart(4,'0');
  // 220 ascending keys with the midpoint split: pages of 73, 73 and 74 rows; the second and third share the 4-page chunk.
  for(let i=0;i<220;i++)add(key(i));
  assert.equal(idx.pageCount,3);assert.deepEqual(idx.pageCensus().stores.map(s=>[s.capacity,s.liveSlots]),[[1,1],[4,2]]);
  const cursor=idx.rows(),seen=open(cursor,75);assert.deepEqual(seen,Array.from({length:75},(_,i)=>i),'suspended inside the second page');
  // Deleting the second page's last 7 rows leaves it under the minimum: it merges into the first page and is released.
  for(let i=139;i<146;i++)assert.equal(del(key(i)),i);
  assert.equal(idx.pageCount,2);assert.deepEqual(idx.pageCensus().stores.map(s=>[s.capacity,s.liveSlots]),[[1,1],[4,1]]);
  // New keys split the last page: the new page takes the released slot.
  for(let i=0;i<80;i++)add('z'+String(i).padStart(4,'0'));
  assert.equal(idx.pageCount,3);assert.deepEqual(idx.pageCensus().stores.map(s=>[s.capacity,s.liveSlots]),[[1,1],[4,2]],'the released slot is reused');
  const rest=[...cursor];
  assert.deepEqual(rest.slice(0,64),Array.from({length:64},(_,i)=>75+i),'the released page, read from its own bytes');
  assert.ok(rest.every(r=>r<300),'no poison row number: '+rest.filter(r=>r>=300).slice(0,3));
});


// ---------- VERSION (S4 only) ----------
/** At every capture the ledger reads each counted provider's version; the store set it then walks must be the one that
 * version was first read with (the version moves whenever the set changes: contract C7). The chunk added inside a
 * SelectorIndex redistribution is the case a page-level version step alone would miss. */
function watchVersions(l,name,provider,version){
  const seen=new Map(),ids=new Map(),id=b=>{let n=ids.get(b.buffer);if(n===undefined)ids.set(b.buffer,n=ids.size);return n;};
  l.registerCounted(name,()=>provider(),()=>{const v=version(),stores=[...provider()].map(id).join(',');const before=seen.get(v);
    if(before===undefined)seen.set(v,stores);else assert.equal(stores,before,name+': the store set changed under version '+v);return v;},'tables');
  return seen;
}
for(const [name,make] of Object.entries(LEDGERS))
test('VERSION '+name+': each index class moves its version with every change of its chunk set (SelectorIndex redistribution, CompactOrderIndex split and merge, PagedLogicalRows growth)',S4,()=>{
  const l=make(),s=new SelectorIndex(undefined,l),keys=[],full=(row,key)=>Buffer.compare(keys[row],key);
  const sv=watchVersions(l,'lookup',()=>s.privateMemoryBuffers(),()=>s.memoryBackingVersion);
  const o=new CompactOrderIndex(24),ov=watchVersions(l,'order',()=>o.privateMemoryBuffers(),()=>o.memoryBackingVersion);
  const rows=new PagedLogicalRows(temp(),l),rv=watchVersions(l,'rows',()=>rows.buffers(),()=>rows.memoryBackingVersion);
  for(let i=0;i<4000;i++){const key=Buffer.from('v'+i);keys.push(key);s.insert(key,i,full);o.insert(key,i,full);if(i%25===0)l.sample();}
  for(let i=0;i<3000;i++){s.delete(keys[i],full);o.delete(keys[i],full);if(i%25===0)l.sample();}
  for(let i=0;i<20000;i++){rows.set(i,{offset:i,bytes:1,sha256:'a'.repeat(64),sequence:i});if(i%500===0)l.sample();}
  l.sample();
  assert.ok(s.pageCensus().chunks>=2&&o.pageCensus().chunks>=1&&rows.pageCensus().chunks>=2,'chunks were added');
  assert.ok(sv.size>10&&ov.size>10&&rv.size>2,'versions were read at many captures');
  rows.close();l.close();
});

for(const [name,make] of Object.entries(LEDGERS))
test('PIN '+name+': PagedLogicalRows closed inside a stable frame: its chunks drop only when the frame ends, and then the owned figures follow (its version moves at the drop)',S4,()=>{
  const l=make(),rows=new PagedLogicalRows(temp(),l);l.registerCounted('rows',()=>rows.buffers(),()=>rows.memoryBackingVersion,'tables');
  for(let i=0;i<9000;i++)rows.set(i,{offset:i,bytes:1,sha256:'b'.repeat(64),sequence:i});
  const before=l.sample().trackedOwnedBackingBytes;assert.equal(before,rows.pageCensus().allocatedBytes+PAGE);
  // The close also drops the dedicated read buffer, a store of its own: the frame reports that change, as at the parent.
  assert.throws(()=>l.withStableBacking(()=>{rows.close();assert.ok(rows.pageCensus().pendingDropBytes>0,'pinned: the chunks wait');}),changed);
  assert.equal(rows.pageCensus().allocatedBytes,0,'dropped once the frame ended');
  assert.equal(l.sample().trackedOwnedBackingBytes,0,'the dropped chunks left the owned figures');l.close();
});

test('MR-107: a one-row close reports exact table backing during pool retirement', t => {
  const samples = [];
  let closing = false;
  let rows;
  LEDGER.buffers = () => reported => {
    if (!closing) return;
    const stores = new Set(Array.from(rows.buffers(), view => view.buffer));
    const backing = Array.from(stores).reduce((bytes, store) => bytes + store.byteLength, 0);
    samples.push({ reported: reported.tables, backing, version: rows.memoryBackingVersion });
  };
  t.after(() => { delete LEDGER.buffers; });

  const ledger = new OwnerMemoryLedger({ stage3A: true });
  rows = new PagedLogicalRows(temp(), ledger);
  ledger.registerCounted('rows', () => rows.buffers(), () => rows.memoryBackingVersion, 'tables');
  rows.appendVacant();
  assert.equal(ledger.sample().trackedOwnedBackingBytes, 2 * PAGE);

  const before = rows.memoryBackingVersion;
  closing = true;
  withNativeOwner(ledger, () => rows.close());
  const during = samples.slice();
  assert.equal(ledger.sample().trackedOwnedBackingBytes, 0);
  closing = false;
  ledger.close();

  const poisonSamples = during.filter(sample => sample.backing === PAGE);
  assert.ok(poisonSamples.length >= 2, 'both native scratch boundaries sampled the retiring page');
  assert.deepEqual(during.filter(sample => sample.reported !== sample.backing), [],
    'each close sample reports the current table backing');
  assert.ok(poisonSamples.every(sample => sample.version > before),
    'the dedicated page drop moved the version before pool retirement sampled it');
});
