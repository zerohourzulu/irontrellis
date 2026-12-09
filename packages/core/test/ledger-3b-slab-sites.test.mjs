// MEM-01 3B commits S3a-S3d (3B note 01 §2.3-§2.6, §5 rows S3a-d; RULINGS-09): the scratch call sites moved to the owner
// ledger's slab pool (withScratchSlots). Each moved site keeps its outputs byte-exact (D42); only the named resource fields
// move (D40-S2-1..3). Rows:
//  LINES  (S3a) slots come from the partition of their backing line: a slab is only ever shown on one line, so nested
//         scopes on two lines (a 'buffers' key around a 'staging' packet, as SourceIntentIndex.set nests them) never make a
//         store 'unclassified' on an option-off ledger (the facts owner refuses memory() on unclassified bytes). Each
//         line keeps its own empty reserve per width.
//  NUM    (S3a) a number source is a zero-filled slot of that length (fresh, reused, after close, and without a ledger).
//  SITE   per moved site, on a stage-3A and an option-off ledger: a seeded sequence against a Map reference; every slot
//         released (no live slot or fallback after the sequence); the site took slots (census: a slab exists); and a GOLD
//         digest of the site's work-file bytes, its metrics and the ledger's non-resource counts (scopes observed, the
//         deepest nesting, the text bound peak) pinned at the parent commit: the move changes no output byte and no count.
//         A view that outlived its scope would read 0xA5 poison (test build) and break the Map comparison or a checksum.
// L5 (3B slice-A review): each SITE row also names the function that must take its slots (the census alone sees a composite
// workload's slots from any site), and the inspect-metadata-work rows also pin the written frames (every append's length,
// offset and bytes), not only what decodes.
// Contrasts (the commit messages carry the runs): on the parent of each commit the SITE row of the moved site fails with
// "the site takes no slot" (census slabs 0); LINES fails with 16384 unclassified bytes; NUM fails with SLAB_SLOT_SIZE.
import { fileURLToPath } from "node:url";
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
const WIN_SKIP_GOLDACL = process.platform === "win32" && "the pinned figures are Linux figures; on Windows each new work-file folder adds the ACL-note scopes and bytes of f21 section 3A";
// MEM-01 3B commit 8 (resident tier): these rows pin each site's slot traffic and GOLD figures on the physical path (packet and descriptor reads). A stage-3A owner's resident arena is set here below one page, so every row
// keeps the physical path (packet files, descriptor pages and their checks) as at the parent; the resident tier and its
// spill have their own rows (entity-runtime-3b-r08-resident*.test.mjs).
setLedgerSeamsForTests({...(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:{}),residentRowBytes:1});

const SLAB=16*1024;
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-slab-sites-')));
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
/** 3B slice-A review L5 (REVIEW-3B-SLICE-A-01, Low 5): which source function took each slot call on a ledger: the first
 * stack frame outside the ledger, staging-buffer.ts and this file, as "file Function". The census alone sees every slot
 * of a composite workload, so a row could stay green before its own site moved; each SITE row names its function. */
const TAKERS=new WeakMap();
function callerOf(stack){
  for(const line of stack.split('\n').slice(1)){
    const m=/^\s*at (?:(.+?) \()?(?:file:\/\/)?([^()\s]+?):\d+:\d+\)?$/.exec(line);if(!m)continue;
    const file=path.basename(m[2]);if(file==='owner-memory-ledger.ts'||file==='staging-buffer.ts'||file==='ledger-3b-slab-sites.test.mjs')continue;
    // Attribute phased encoding and packet helpers to the writer which took the slot.
    if(file==='json-packet.ts'||(file==='compact-record-store.ts'&&m[1]==='withKey'))continue;
    return file+' '+(m[1]??'<anonymous>');
  }
  return 'unknown';
}
function tracking(l){const takers=new Set(),inner=l.withScratchSlots.bind(l);TAKERS.set(l,takers);
  l.withScratchSlots=(...args)=>{takers.add(callerOf(new Error().stack??''));return inner(...args);};return l;}
const LEDGERS={'stage-3A':()=>tracking(new OwnerMemoryLedger({stage3A:true})),'option-off':()=>tracking(new OwnerMemoryLedger())};
/** The ledger figures that are counts, not resource fields: unchanged by a pure move. */
/** 3B commit 4: on a stage-3A ledger each seal sweep (RETIRE when a written work file is released) shows its scratch in
 * one scope of its own; those scopes are taken out of the count and named (sealScopes), and the deepest nesting is at
 * least 1 once one ran. Everything else is compared with the parent's pin as before. */
const counts=l=>{const s=l.snapshot(),seal=typeof l.sealCensus==='function'?l.sealCensus():{tracked:false},sealScopes=seal.tracked?seal.sweepScopes??0:0;
  return {scopes:s.scratchScopesObserved-sealScopes,deepest:sealScopes!==0&&s.maxConcurrentScratchScopes===1?'seal:1':s.maxConcurrentScratchScopes,textPeak:s.textUtf16UpperBoundBytesPeak,temporaryPeak:s.temporaryProvidersPeak,workFiles:l.workFileInputs().values};};
const sha=(...parts)=>{const h=createHash('sha256');for(const p of parts)h.update(typeof p==='string'?p:Buffer.from(p.buffer,p.byteOffset,p.byteLength));return h.digest('hex');};
// MEM-01 3B commit 12: on stage-3A owners canonical membership is no longer logical index rows, so the two stage-3A rows
// "entity-runtime logical index" and "entity-runtime fact rows" take fewer scopes, a smaller text peak and (fact rows) fewer
// key-file bytes; their slot bytes (digest) are unchanged. Their counts were re-pinned at commit 12; option-off rows unchanged.
// MEM-01 3B commit 13: stage-3A selectors keep 8-byte hashes (341 entries per page, floor 227), so their pages split and
// redistribute at other points: the stage-3A rows "entity-runtime logical index" and "source-intent-index" open more scopes
// (redistribution scopes); slot bytes (digest) unchanged. Re-pinned at commit 13; option-off rows unchanged.
// f17 (MR-106, MR-123): a verified root after the first authenticates only the rows written since the last one, so the two
// "entity-runtime fact rows" rows open fewer scratch scopes (stage-3A 9,191 -> 9,168; option-off 8,661 -> 8,647); digest,
// depth, text peak and work-file bytes unchanged. Re-pinned at f17.
/** GOLD is computed at the parent commit by this same file with SLAB_SITES_PRINT_GOLD=1 (which prints each row's value and
 * skips the slot checks the parent cannot pass). */
const PRINT=process.env.SLAB_SITES_PRINT_GOLD==='1';
function checkGold(key,got){if(PRINT){console.log('GOLD '+JSON.stringify([key,got]));return;}
  // a 'seal:1' deepest (only seal sweeps reached depth 1) matches a pinned 0 or 1
  if(got?.counts?.deepest==='seal:1'){const want=GOLD[key]?.counts?.deepest;assert.ok(want===0||want===1,key+': deepest '+want);got={...got,counts:{...got.counts,deepest:want}};}
  assert.deepEqual(got,GOLD[key],key);}
/** After a sequence: every slot released, the named function took slots (taker, L5), and the site took slots (the reserve
 * slabs remain), on as many lines as it has moved scopes (a partition per line holds a reserve slab once used). */
function released(l,site,lines,named){if(PRINT)return;
  // L5: each named function itself took slots (not only some other site of the same workload).
  const takers=[...(TAKERS.get(l)??[])];for(const taker of named)assert.ok(takers.includes(taker),site+': no slot taken by '+taker+' (slot calls came from: '+takers.join('; ')+')');
  const c=l.slabCensus();assert.equal(c.liveSlotBytes,0,site+': a slot is still live');assert.equal(c.liveFallbacks,0,site+': a fallback is still live');assert.ok(c.slabs>0,site+': the site takes no slot (census slabs 0)');assert.equal(c.partitions,lines,site+': slots on '+c.partitions+' lines, expected '+lines);}
/** Each row pinned at the parent of the commit that moves its site. */
// Streamed logical publication and scoped selector/authentication digests affect scope counts and nesting.
const GOLD={
 // Pinned at 378df78 (S2), the parent of S3a. The known-root-memo rows: re-pinned at 4aac09b (the parent of S4) with
 // lookupAllocatedBytes left out of the digest (D40-S4-1); the counts are unchanged.
 "source-intent-index stage-3A":{"digest":"4b4f4dbb82ad96a87469fd685a7694fc005b3c03afdd9facb9b6729cff20d81f","counts":{"scopes":11898,"deepest":4,"textPeak":8740,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":116333,"workFileLength":0}}},
 "known-root-memo stage-3A":{"digest":"f950dc3f8786dba3b74b8458e3b3555d6abc0529cf242af775ce95c7412b7c31","counts":{"scopes":6705,"deepest":1,"textPeak":148,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":53385,"workFileLength":0}}},
 "source-intent-index option-off":{"digest":"4b4f4dbb82ad96a87469fd685a7694fc005b3c03afdd9facb9b6729cff20d81f","counts":{"scopes":10848,"deepest":4,"textPeak":8740,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":116333,"workFileLength":0}}},
 "known-root-memo option-off":{"digest":"f950dc3f8786dba3b74b8458e3b3555d6abc0529cf242af775ce95c7412b7c31","counts":{"scopes":3714,"deepest":1,"textPeak":148,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":53385,"workFileLength":0}}},
 "known-root-memo no ledger":{"digest":"f950dc3f8786dba3b74b8458e3b3555d6abc0529cf242af775ce95c7412b7c31"},
 // Pinned at 38e6c8e (S3a), the parent of S3b. Re-pinned at 4aac09b (the parent of S4) with orderedIndexAllocatedBytes
 // left out of the digest (D40-S4-1); the counts are unchanged.
 // Phased writes release the lookup before consuming the native digests. Cold reads also scope the line and text.
 "compact-record-store stage-3A":{"digest":"7ed88db754e643969c8e094c52504796ec793d594410d5ab4fb767a29a0075e4","counts":{"scopes":29987,"deepest":4,"textPeak":6042,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":294966,"workFileLength":0}}},
 "compact-record-store option-off":{"digest":"7ed88db754e643969c8e094c52504796ec793d594410d5ab4fb767a29a0075e4","counts":{"scopes":9962,"deepest":2,"textPeak":6042,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":294966,"workFileLength":0}}},
 "compact-record-store no ledger":{"digest":"7ed88db754e643969c8e094c52504796ec793d594410d5ab4fb767a29a0075e4"},
 // Pinned at 31a7382 (S3b), the parent of S3c.
 // 3B commit 5 (re-pinned on purpose, digest unchanged): on stage-3A ledgers the namespace counts go through the counter
 // table, so a changed count of a present name is written only when settled or evicted (fewer scopes and appended bytes),
 // the table's text is shown on tables (textPeak), and the snapshot settles first. Option-off rows are unchanged.
 "entity-runtime logical index stage-3A":{"digest":"5addf45eb28008f95eee08b2b9f6776423be3c9a801bddbc16013bbdf60ba79b","counts":{"scopes":4873,"deepest":2,"textPeak":12268,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":99203,"workFileLength":0}}},
 "canonical-record-backing undo stage-3A":{"digest":"20a5bfbc35ba453cbf15f12abf44d499a0f5163e296d590495062cf9c8fd74d8","counts":{"scopes":25300,"deepest":2,"textPeak":16710,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":186411,"workFileLength":0}}},
 "entity-runtime logical index option-off":{"digest":"5addf45eb28008f95eee08b2b9f6776423be3c9a801bddbc16013bbdf60ba79b","counts":{"scopes":15305,"deepest":4,"textPeak":10084,"temporaryPeak":1,"workFiles":{"workFileAppendedBytes":1494709,"workFileLength":0}}},
 "canonical-record-backing undo option-off":{"digest":"20a5bfbc35ba453cbf15f12abf44d499a0f5163e296d590495062cf9c8fd74d8","counts":{"scopes":23061,"deepest":1,"textPeak":11580,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":186411,"workFileLength":0}}},
 "canonical-record-backing undo no ledger":{"digest":"20a5bfbc35ba453cbf15f12abf44d499a0f5163e296d590495062cf9c8fd74d8"},
 // Pinned at 31a7382 (S3b), the parent of S3c (fact rows).
 // 3B commit 5 (re-pinned on purpose, digest unchanged): the counter table, as for the logical index row above.
 // Against Q (9,236 scopes, 91,494 work-file bytes): P3 (MR-78, f7 a5f7fbb7) encodes long selector keys inside the existing scratch
 // scope after reserving a slot by their UTF-8 length (-30 scopes, +62 work-file bytes); P3b (MR-79) publishes authority changes while
 // their records are open (-15 scopes). The fact digest is unchanged.
 "entity-runtime fact rows stage-3A":{"digest":"f368ae1423faa5fcfc8aac0a42da7eb14246f71c49e3f4b4873211aa265758ca","counts":{"scopes":9168,"deepest":4,"textPeak":6508,"temporaryPeak":2,"workFiles":{"workFileAppendedBytes":91556,"workFileLength":91556}}},
 "entity-runtime fact rows option-off":{"digest":"f368ae1423faa5fcfc8aac0a42da7eb14246f71c49e3f4b4873211aa265758ca","counts":{"scopes":8647,"deepest":5,"textPeak":7164,"temporaryPeak":2,"workFiles":{"workFileAppendedBytes":298102,"workFileLength":106530}}},
 // Pinned at 5be7a64 (S3c), the parent of S3d.
 "indexed-event-backing stage-3A":{"digest":"3d2692f853bc906ea7af47d85efa256a739bea01088e65c8592f8920ead0c7ad","counts":{"scopes":472,"deepest":2,"textPeak":7236,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":121589,"workFileLength":0}}},
 "inspect-metadata-work stage-3A":{"digest":"703524eb2b159fa1f766960571ecface589dd21899e21de07ccf1e6c43a38aa9","counts":{"scopes":16910,"deepest":2,"textPeak":0,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":246145,"workFileLength":0}}},
 "indexed-event-backing option-off":{"digest":"3d2692f853bc906ea7af47d85efa256a739bea01088e65c8592f8920ead0c7ad","counts":{"scopes":151,"deepest":1,"textPeak":0,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":121589,"workFileLength":0}}},
 "inspect-metadata-work option-off":{"digest":"703524eb2b159fa1f766960571ecface589dd21899e21de07ccf1e6c43a38aa9","counts":{"scopes":4639,"deepest":1,"textPeak":0,"temporaryPeak":0,"workFiles":{"workFileAppendedBytes":246145,"workFileLength":0}}},
 "indexed-event-backing no ledger":{"digest":"3d2692f853bc906ea7af47d85efa256a739bea01088e65c8592f8920ead0c7ad"},
 "inspect-metadata-work no ledger":{"digest":"703524eb2b159fa1f766960571ecface589dd21899e21de07ccf1e6c43a38aa9"},
 // 3B slice-A review L5: the written metadata frames (every WorkFile.append: length, returned offset and bytes, in order),
 // pinned at 5be7a64 (the parent of S3d), where InspectMetadataWork.#put still wrote dedicated copies.
 "inspect-metadata-work frames stage-3A":{"appends":823,"frames":"13b25e0ded5396845583822bb8c5831232601548b1210c38b5d7b42da16f940f"},
 "inspect-metadata-work frames option-off":{"appends":823,"frames":"13b25e0ded5396845583822bb8c5831232601548b1210c38b5d7b42da16f940f"},
 "inspect-metadata-work frames no ledger":{"appends":823,"frames":"13b25e0ded5396845583822bb8c5831232601548b1210c38b5d7b42da16f940f"},
};

// ---------- LINES ----------
test('LINES option-off: nested slot scopes on two lines show two slabs, one per line; nothing is unclassified',()=>{
  const l=new OwnerMemoryLedger();
  const inner=l.withScratchSlots('',['key-bytes'],'buffers',([k])=>l.withScratchSlots('',['packet-bytes'],'staging',([p])=>{
    assert.notEqual(k.buffer,p.buffer,'a slab is shown on one line only');return {s:l.sample(),c:l.slabCensus()};}));
  assert.equal(inner.s.activeScratchBackingBytes,2*SLAB);assert.equal(inner.c.partitions,2);
  const a=l.classifiedAllocationSamples();
  assert.equal(a.bufferAndTextPeaks.unclassified,0,'no store is shown on two lines');
  assert.equal(a.peaks.buffers,SLAB);assert.equal(a.peaks.staging,SLAB);
  const c=l.slabCensus();assert.equal(c.slabs,2,'one empty reserve per line and width');assert.equal(c.reserveBytes,2*SLAB);
});
test('LINES stage-3A: the same nesting is owned buffers, one slab per line, each line its own reserve',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  const s=l.withScratchSlots('',['key-bytes'],'buffers',()=>l.withScratchSlots('',['packet-bytes'],'staging',()=>l.sample()));
  assert.equal(s.trackedOwnedBackingBytes,2*SLAB);assert.equal(s.activeScratchBackingBytes,2*SLAB);
  assert.equal(l.classifiedAllocationSamples().bufferAndTextPeaks.unclassified,0);
  assert.equal(l.slabCensus().slabs,2);
});

// ---------- NUM ----------
test('NUM a number source is a zero-filled slot of that length: fresh, reused after a dirty slot, after close, and without a ledger',async()=>{
  const {withSlots}=await import('../src/staging-buffer.ts');
  for(const make of Object.values(LEDGERS)){const l=make();
    l.withScratchSlots('',[8],'staging',([v])=>{assert.equal(v.byteLength,8);assert.deepEqual([...v],new Array(8).fill(0));v.fill(0xff);});
    l.withScratchSlots('',[8,16],'staging',([v,w])=>{assert.deepEqual([...v],new Array(8).fill(0),'reused slot is zeroed');assert.deepEqual([...w],new Array(16).fill(0));});
    l.withScratchSlots('',[3000],'staging',([v])=>{assert.equal(v.byteLength,3000);assert.ok(v.every(b=>b===0));});
    l.close();l.withScratchSlots('',[5],'staging',([v])=>{assert.equal(v.byteLength,5);assert.equal(v.buffer.byteLength,5,'closed: a dedicated store');assert.ok(v.every(b=>b===0));});}
  withSlots(undefined,'',[7,'ab'],'staging',([v,w])=>{assert.equal(v.buffer.byteLength,7);assert.ok(v.every(b=>b===0));assert.equal(w.toString(),'ab');assert.equal(w.buffer.byteLength,2);});
});

// ---------- SITE: S3a ----------
/** SourceIntentIndex: keys of 0 to 3,000 bytes (above 2,048: an exact dedicated fallback), multibyte text, updates,
 * deletes and re-adds (compaction runs), gets of present and absent keys. */
async function sourceIntentRun(make){
  const {SourceIntentIndex}=await import('../src/source-intent-index.ts');
  const l=make(),dir=temp(),index=new SourceIntentIndex(dir,l,()=>{},()=>{},()=>{}),ref=new Map(),r=rng(7);
  const keyOf=()=>{const n=Math.floor(r()*40);return n===0?'':n===1?'k'.repeat(2100):n===2?'é€'.repeat(1+Math.floor(r()*30)):'key:'+Math.floor(r()*300);};
  for(let i=0;i<1500;i++){const op=r(),key=keyOf();
    if(op<0.55){const value='v'+i+':'+'x'.repeat(Math.floor(r()*80));index.set(key,value);ref.set(key,value);}
    else if(op<0.75){assert.equal(index.delete(key),ref.delete(key));}
    else assert.equal(index.get(key),ref.get(key));}
  for(const [k,v] of ref)assert.equal(index.get(k),v);
  assert.deepEqual([...index.entries()],[...ref.entries()]);
  const m=index.workFileMetrics(),file=index.file.read(0,index.file.length);
  const digest=sha(JSON.stringify(m),file,JSON.stringify([...ref.entries()]));
  released(l,'SourceIntentIndex',2,['source-intent-index.ts SourceIntentIndex.withKey','source-intent-index.ts <anonymous>']);
  index.close();const c=counts(l);l.close();return {digest,counts:c};
}
/** KnownRootMemo: positions 0 to 400, root replacements and repeats, gets of present and absent positions. */
async function knownRootRun(make){
  const {KnownRootMemo}=await import('../src/known-root-memo.ts');
  const l=make?.(),memo=new KnownRootMemo(temp(),l),ref=new Map(),r=rng(11);
  const root=()=>'0x'+createHash('sha256').update(String(Math.floor(r()*50))).digest('hex');
  for(let i=0;i<1200;i++){const p=Math.floor(r()*400);if(r()<0.6){const v=root();memo.set(p,v);ref.set(p,v);}else assert.equal(memo.get(p),ref.get(p));}
  for(const [p,v] of ref)assert.equal(memo.get(p),v);
  const m=memo.metrics(),file=memo.file.read(0,memo.file.length);
  // D40-S4-1 (S4): lookupAllocatedBytes counts whole page chunks; it is a resource field, checked against the page census
  // in ledger-3b-slab-pages.test.mjs, and left out of this digest.
  const digest=sha(JSON.stringify({...m,fileReads:undefined,lookupAllocatedBytes:undefined}),file);
  if(l)released(l,'KnownRootMemo',1,['known-root-memo.ts KnownRootMemo.set']);
  memo.close();if(!l)return {digest};const c=counts(l);l.close();return {digest,counts:c};
}
// ---------- SITE: S3b ----------
/** CompactRecordStore: puts of short and long bodies (payloads above 2,048 bytes take an exact fallback; bodies beyond the
 * small body budget go to the work file), updates, deletes, gets, commits (compaction), and event reads through a
 * provider (the event read-back site). */
async function recordStoreRun(make){
  const {CompactRecordStore}=await import('../src/s1/compact-record-store.ts');const {canonicalRecordText,positionKey}=await import('../src/state-records.ts');
  const events=Array.from({length:40},(_,i)=>({id:'event:'+i,note:'é'.repeat(i*7)}));
  const leafOf=(key,body)=>createHash('sha256').update(Buffer.from([0])).update('event','utf8').update(Buffer.from([0])).update(key).update(Buffer.from([0])).update(createHash('sha256').update(body).digest()).digest();
  const eventProvider={count:()=>events.length,record:i=>events[i],leaf:i=>new Uint8Array(leafOf(Buffer.from(positionKey(i)),Buffer.from(canonicalRecordText(events[i]))))};
  // MEM-01 3B commit 11: a stage-3A store's key and extent caches are off here (zero budgets), so this row keeps pinning the
  // physical path's slot traffic and GOLD figures; the caches have their own rows (record-store-3b-r07-cache.test.mjs).
  const l=make?.(),s=new CompactRecordStore({...(l?{memoryLedger:l}:{}),bodyBudgetBytes:24*1024,slabBytes:8*1024,keyCacheBytes:0,extentCacheBytes:0,tempParent:temp(),eventProvider}),ref=new Map(),r=rng(13);
  // As the entity runtime registers them (a stage-3A ledger grants shown subviews only of registered stores).
  if(l){l.registerCounted('storeBodies',()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion,'bodiesInMemory');l.registerCounted('storeTables',()=>s.privateTableBuffers(),()=>s.tableBackingVersion,'tables');}
  for(let i=0;i<1500;i++){const op=r(),kind=r()<0.5?'agent':'intent',key=(kind==='agent'?'agent:':'intent:')+Math.floor(r()*120)+(r()<0.05?'-ü'.repeat(40):'');
    if(op<0.5){const body={id:key,n:i,note:'z'.repeat(Math.floor(r()<0.1?2100+r()*900:r()*300))};s.put(kind,key,body);ref.set(kind+'|'+key,body);}
    else if(op<0.62){assert.equal(s.delete(kind,key),ref.delete(kind+'|'+key));}
    else if(op<0.85)assert.deepEqual(s.get(kind,key),ref.get(kind+'|'+key));
    else{const p=Math.floor(r()*45);assert.deepEqual(s.get('event',positionKey(p)),events[p]);}
    if(i%97===96)s.commit();}
  for(const [k,v] of ref){const [kind,key]=k.split('|');assert.deepEqual(s.get(kind,key),v);}
  const entries=[...s.entries()].map(e=>JSON.stringify(e));
  // D40-S4-1 (S4): orderedIndexAllocatedBytes counts whole page chunks; it is a resource field and left out of this digest.
  const digest=sha(JSON.stringify({...s.metrics(),orderedIndexAllocatedBytes:undefined}),JSON.stringify(s.compactionMetrics()),s.root(),s.verifiedRoot(),JSON.stringify(entries),...s.privateBodyBuffers());
  if(l)released(l,'CompactRecordStore',2,['compact-record-store.ts CompactRecordStore.put','compact-record-store.ts CompactRecordStore.get']);
  s.close();if(!l)return {digest};const c=counts(l);l.close();return {digest,counts:c};
}
for(const [name,make] of Object.entries(LEDGERS))
  test('SITE S3b compact-record-store '+name+': Map-equal, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{checkGold('compact-record-store '+name,await recordStoreRun(make));});
test('SITE S3b compact-record-store without a ledger: the same bytes as with one',async()=>{checkGold('compact-record-store no ledger',await recordStoreRun(undefined));});

// ---------- SITE: S3c ----------
/** The entity runtime's logical index (committed logical packets, LogicalIndex.putCommitted) through its event cycle:
 * sets, deletes and re-adds across 400 committed events. */
async function logicalIndexRun(make){
  const {createOrdinaryReplayState}=await import('../src/state.ts');const {FORMAT2}=await import('../src/s1/foundation.ts');const {installEntityRuntime,entityRuntime}=await import('../src/entity-runtime.ts');
  const l=make(),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});const rt=entityRuntime(s),r=rng(17),ref=new Map();
  for(let e=0;e<400;e++){rt.begin();for(let j=0;j<1+Math.floor(r()*4);j++){const name='names'+Math.floor(r()*3),key='n'+Math.floor(r()*90)+(r()<0.05?'-'+'ü'.repeat(1200):'');const set=ref.get(name)??new Set();ref.set(name,set);
      if(r()<0.75){rt.index.set(name,key);set.add(key);}else{rt.index.delete(name,key);set.delete(key);}}rt.commit();}
  const view={};for(const [name,set] of ref){assert.equal(rt.index.size(name),set.size);for(const key of set)assert.ok(rt.index.has(name,key));view[name]=[...rt.index.keys(name)];assert.deepEqual([...view[name]].sort(),[...set].sort());}
  const digest=sha(JSON.stringify(view),rt.index.file.read(0,rt.index.file.length));
  released(l,'LogicalIndex',2,['entity-runtime.ts #writeLogicalPacket']);
  rt.close();const c=counts(l);l.close();return {digest,counts:c};
}
/** FileUndoBacking.set (sessions only: the three commands run planned roots only, where set() refuses): undo lists with
 * absent and present priors, strings split at 64 code units and at surrogate pairs, records over 2,048 bytes. */
async function undoRun(make){
  const {FileUndoBacking}=await import('../src/canonical-record-backing.ts');const {leafOf,recordKey}=await import('../src/state-records.ts');
  const l=make?.(),u=new FileUndoBacking(temp(),{},l),r=rng(19),written=[];
  for(let p=0;p<300;p++){const undo=[];for(let j=0;j<Math.floor(r()*5);j++){const key='agent:'+Math.floor(r()*500);
      if(r()<0.3){undo.push([recordKey('agent',key),undefined]);continue;}
      const record={id:key,note:r()<0.1?'x'.repeat(2500):'é😀'.repeat(Math.floor(r()*50)),n:p,list:[j,null,true,'q"\\']};
      undo.push([recordKey('agent',key),{kind:'agent',key,record,leaf:leafOf('agent',key,record)}]);}
    u.set(p,undo);written.push(undo);}
  const back=written.map((_,p)=>JSON.stringify(u.get(p),(k,v)=>v instanceof Uint8Array?Buffer.from(v).toString('hex'):v));
  written.forEach((undo,p)=>assert.equal(back[p],JSON.stringify(undo,(k,v)=>v instanceof Uint8Array?Buffer.from(v).toString('hex'):v)));
  const digest=sha(JSON.stringify(back),String(u.entriesWritten),String(u.bodiesWritten),u.file.read(0,u.file.length));
  if(l)released(l,'FileUndoBacking',1,['canonical-record-backing.ts emit']);
  u.close?.();if(!l)return {digest};const c=counts(l);l.close();return {digest,counts:c};
}
for(const [name,make] of Object.entries(LEDGERS)){
  test('SITE S3c entity-runtime logical index '+name+': reference-equal, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{checkGold('entity-runtime logical index '+name,await logicalIndexRun(make));});
  test('SITE S3c canonical-record-backing undo '+name+': reference-equal, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{checkGold('canonical-record-backing undo '+name,await undoRun(make));});
}
/** The entity runtime's fact rows (EntityRuntime.commit) through a combined replay of the v2-g3 budget history, which
 * admits intents: the fact file's bytes and every admission's facts. */
async function factsRun(make){
  const {recordHash}=await import('../src/hash.ts');const {STORE_LINE_VERSIONS}=await import('../src/store.ts');const {replayHeldWithCombinedOwner}=await import('../src/replay-held-combined-owner.ts');
  const {entityRuntime}=await import('../src/entity-runtime.ts');const {readAdmissionBudgetFacts}=await import('../src/state.ts');
  const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../../..'),events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-g3/histories/budget-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  const l=make(),fd=fs.openSync(file,'r');
  let factChunk=false;
  const scope=l.withScratch.bind(l);
  l.withScratch=(text,buffers,use,line)=>{
    if(l.stage3A&&!factChunk&&line==='staging'&&buffers.length&&buffers[0].byteLength>0){
      const stack=new Error().stack??'';
      if(stack.includes('writeJsonPacket')&&callerOf(stack)==='entity-runtime.ts EntityRuntime.commit'){
        assert.equal(buffers[0].buffer.byteLength,buffers[0].byteLength);
        factChunk=true;
      }
    }
    return scope(text,buffers,use,line);
  };
  try{const replay=replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp()}}),rt=entityRuntime(replay.state);
    const facts=replay.withRead(()=>[...replay.state.intentAdmissions.keys()].map(id=>JSON.stringify([id,readAdmissionBudgetFacts(replay.state,id)],(k,v)=>typeof v==='bigint'?String(v):v)));
    assert.ok(facts.length>0,'the history admits intents');
    const digest=sha(JSON.stringify(facts),rt.factFile.read(0,rt.factFile.length));
    if(l.stage3A)assert.ok(factChunk,'the streamed fact packet uses a live, dedicated staging chunk');
    released(l,'EntityRuntime facts',2,l.stage3A?[]:['entity-runtime.ts EntityRuntime.commit']);const c=counts(l);replay.recordView?.close();return {digest,counts:c};}
  finally{fs.closeSync(fd);}
}
for(const [name,make] of Object.entries(LEDGERS))
  test('SITE S3c entity-runtime fact rows '+name+': replayed facts, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{checkGold('entity-runtime fact rows '+name,await factsRun(make));});
test('SITE S3c canonical-record-backing undo without a ledger: the same bytes as with one',async()=>{checkGold('canonical-record-backing undo no ledger',await undoRun(undefined));});

// ---------- SITE: S3d ----------
/** IndexedEventBacking.append: 80 events whose encoded lines run from about 200 bytes to over 2,048 (those keep the
 * dedicatedRead route), each registered and committed. */
async function eventBackingRun(make){
  const {IndexedEventBacking}=await import('../src/indexed-event-backing.ts');const {encodeLine}=await import('../src/store.ts');const {FORMAT2}=await import('../src/s1/foundation.ts');
  const l=make?.(),b=new IndexedEventBacking(temp(),()=>{},l),r=rng(23),lines=[];b.bindReplayMetadata();let previous=null;
  for(let p=0;p<80;p++){const e={id:'event:s3d-'+p,type:'PRINCIPAL_CREATED',timestamp:1+p,data:{blob:['x'.repeat(r()<0.15?2100+Math.floor(r()*1500):Math.floor(r()*1500)),'é'.repeat(p)]}};
    const line=encodeLine(FORMAT2,previous,e,p);lines.push(line.bytes);b.append(e);b.registerHash(line.recordHash);b.registerPosition(e.id,p);b.commit(createHash('sha256').update(line.bytes).digest());previous=line.recordHash;}
  const file=b.file.read(0,b.file.length);assert.ok(Buffer.concat(lines).equals(file),'appended bytes are the encoded lines');
  const back=Array.from({length:80},(_,p)=>JSON.stringify(b.get(p)));
  const digest=sha(file,JSON.stringify(back));
  if(l)released(l,'IndexedEventBacking',1,['indexed-event-backing.ts IndexedEventBacking.append']);
  b.close();if(!l)return {digest};const c=counts(l);l.close();return {digest,counts:c};
}
/** InspectMetadataWork.#put: three tables with string and number keys, replacements, values with buffers and values over
 * 2,048 bytes (exact fallbacks), and an InspectSequenceSet. */
async function metadataRun(make){
  const {InspectMetadataWork,InspectSequenceSet}=await import('../src/inspect-metadata-work.ts');const {WorkFile}=await import('../src/s1/work-file.ts');
  // L5: the written frames themselves (every append's length, returned offset and bytes, in order), not only what decodes.
  const frames=createHash('sha256'),append=WorkFile.prototype.append;let appends=0;
  WorkFile.prototype.append=function(bytes,...rest){const offset=append.call(this,bytes,...rest);appends++;frames.update(JSON.stringify([bytes.length,offset])).update(Buffer.from(bytes.buffer,bytes.byteOffset,bytes.byteLength));return offset;};
  try{
  const l=make?.(),w=new InspectMetadataWork(temp(),{},l),r=rng(29),tables=['alpha','beta','gamma'].map(s=>w.table(s)),refs=tables.map(()=>new Map()),seq=new InspectSequenceSet(w),seqRef=new Set();
  for(let i=0;i<700;i++){const t=Math.floor(r()*3),key=r()<0.5?Math.floor(r()*120):'k'+Math.floor(r()*120);
    if(r()<0.6){const value={i,s:'v'.repeat(r()<0.1?2500:Math.floor(r()*200)),b:Buffer.from([i&255,1,2])};tables[t].set(key,value);refs[t].set(key,value);}
    else assert.deepEqual(tables[t].get(key),refs[t].get(key));
    if(i%7===0){const n=1+Math.floor(r()*99999);seq.add(n);seqRef.add(n);}}
  const view=tables.map((t,i)=>{const got=[...t.entries()];assert.deepEqual(got,[...refs[i].entries()]);return got;});
  assert.deepEqual([...seq.values()],[...seqRef].sort((a,b)=>a-b));
  const digest=sha(JSON.stringify(w.stats()),JSON.stringify(view),JSON.stringify([...seq.values()]));
  if(l)released(l,'InspectMetadataWork',1,['inspect-metadata-work.ts #put']);
  w.close();checkGold('inspect-metadata-work frames '+(l?l.stage3A?'stage-3A':'option-off':'no ledger'),{appends,frames:frames.digest('hex')});
  if(!l)return {digest};const c=counts(l);l.close();return {digest,counts:c};
  }finally{WorkFile.prototype.append=append;}
}
for(const [name,make] of Object.entries(LEDGERS)){
  test('SITE S3d indexed-event-backing '+name+': lines appended, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{checkGold('indexed-event-backing '+name,await eventBackingRun(make));});
  test('SITE S3d inspect-metadata-work '+name+': Map-equal, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{checkGold('inspect-metadata-work '+name,await metadataRun(make));});
}
test('SITE S3d indexed-event-backing and inspect-metadata-work without a ledger: the same bytes as with one',async()=>{checkGold('indexed-event-backing no ledger',await eventBackingRun(undefined));checkGold('inspect-metadata-work no ledger',await metadataRun(undefined));});

for(const [name,make] of Object.entries(LEDGERS)){
  test('SITE S3a source-intent-index '+name+': Map-equal, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{
    checkGold('source-intent-index '+name,await sourceIntentRun(make));});
  test('SITE S3a known-root-memo '+name+': Map-equal, every slot released, slots taken, GOLD bytes and counts',{skip:name==='stage-3A'&&WIN_SKIP_GOLDACL},async()=>{
    checkGold('known-root-memo '+name,await knownRootRun(make));});
}
test('SITE S3a known-root-memo without a ledger: the same bytes as with one',async()=>{
  checkGold('known-root-memo no ledger',await knownRootRun(undefined));});
