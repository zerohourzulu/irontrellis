// MEM-01 3B F8 (Fable finding F8; 3B-NOTES-02, DELTA-NOTE-3B-SLICE-B-01 F8; Coordinator ruling 21 Nov, option 4). When a
// row of a secondary index cannot be admitted to the resident tier it takes the physical path, and the descriptor pages are
// first filled with a vacant row for every row id given to resident rows before it. On a stage-3A ledger that gap is now
// written once per page (PagedLogicalRows.appendVacantTo: a partial first page read and checked once, each page written,
// hashed and accounted once), not once per row; other ledgers keep the per-row loop (ruling D7). Builder (Claude),
// 21 Nov 2026. Rows:
//  (a) GAP-WRITES   through the public index paths (a source-intent index and the logical index of an entity runtime), with
//                   an arena of 8 pages (the residentRowBytes seam): the first row the arena cannot take (its directory has
//                   filled it) goes physical after N >= 1,000 resident row ids; the descriptor file sees at most
//                   ceil(N/64)+2 page writes. Red on the parent 6e5b5c73: N+1 writes (one per vacant row, then the row).
//  (b) EQUIVALENT   the same gap written by the per-row loop on a second PagedLogicalRows: byte-identical page files, the
//                   same length, activeCount, metrics, backing version and get() for every row; and appendVacantTo against
//                   the loop directly over partial, aligned, no-op and hash-slab-crossing shapes.
//  (c) FAULT        the k-th page write (ENOSPC) or the k-th dependency update fails during the fill: the error surfaces
//                   with its code and reason; length is the rows on the pages fully written and accounted; get() answers
//                   every row below length (no WORK_FILE_MISMATCH).
//  (d) D7           option off (a ledger without stage 3A): no resident tier, the batch is never called, the descriptor
//                   file sees one page write per row (about N).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {PagedLogicalRows} from '../src/paged-logical-rows.ts';
import {RecordStoreError} from '../src/s1/work-file.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'f8-vacant-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
const restoreSeams=()=>setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
function withArena(bytes,build){setLedgerSeamsForTests({...(DENSE?{denseAudit:true}:{}),residentRowBytes:bytes});try{return build();}finally{restoreSeams();}}
const PAGE=4096,ROWS=64,ARENA=8*PAGE;
const noop=()=>{};
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
/** Page writes on one descriptor file (its append and overwrite, counted from here). */
function countWrites(rows){
  const f=rows.file,append=f.append,overwrite=f.overwrite,count={append:0,overwrite:0,get total(){return this.append+this.overwrite;}};
  f.append=function(b){count.append++;return append.call(this,b);};
  f.overwrite=function(o,b){count.overwrite++;return overwrite.call(this,o,b);};
  return count;
}
const pageFile=rows=>rows.file.read(0,rows.file.length);
const allRows=rows=>Array.from({length:rows.length},(_,r)=>rows.get(r));
const shape=rows=>({length:rows.length,activeCount:rows.activeCount,metrics:rows.metrics(),version:rows.memoryBackingVersion,fileLength:rows.file.length});
const descriptor=i=>({offset:i*100,bytes:10+i,sha256:(i%16).toString(16).repeat(64),sequence:i});

/** A stage-3A source-intent index on an 8-page arena, keys set until the first one goes physical. */
function sourceGap(){
  const l=withArena(ARENA,()=>new OwnerMemoryLedger({stage3A:true}));
  const [x]=withArena(ARENA,()=>[new SourceIntentIndex(temp(),l,noop,noop,()=>l.refuse())]);
  const rows=x.rows,count=countWrites(rows);let i=0;
  for(;i<20000&&rows.length===0;i++)x.set('key:'+i,'v'+i);
  assert.equal(x.rows,rows,'precondition: no compaction replaced the descriptor rows');
  return {l,x,rows,count,N:rows.length-1,keys:i};
}
/** A stage-3A entity runtime on an 8-page arena, members of one name committed until the first one goes physical. */
function logicalGap(){
  const l=withArena(ARENA,()=>new OwnerMemoryLedger({stage3A:true})),state=createOrdinaryReplayState(FORMAT2);
  withArena(ARENA,()=>installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true}));
  const rt=entityRuntime(state),ix=rt.index,rows=ix.rows,count=countWrites(rows);let i=0;
  for(;i<20000&&rows.length===0;i++){ix.begin();ix.set('f8:ns','member-'+i);ix.commit();}
  assert.equal(ix.rows,rows,'precondition: no compaction replaced the descriptor rows');
  return {l,rt,ix,rows,count,N:rows.length-1,members:i};
}

test('(a) GAP-WRITES source-intent: the first physical row after N >= 1,000 resident row ids writes the gap once per page (at most ceil(N/64)+2 page writes)',ctx=>{
  const {l,x,rows,count,N,keys}=sourceGap();
  ctx.diagnostic('source-intent N='+N+' descriptor page writes='+count.total+' (append '+count.append+', overwrite '+count.overwrite+') bound='+(Math.ceil(N/ROWS)+2));
  assert.ok(N>=1000&&N>3*ROWS,'precondition: the gap spans several pages (N='+N+')');
  assert.equal(rows.length,N+1);assert.equal(rows.activeCount,1);assert.equal(keys,N+1,'every earlier key was resident');
  assert.ok(x.isResident(0)&&!x.isResident(N),'rows 0..N-1 resident, row N physical');
  assert.ok(count.total<=Math.ceil(N/ROWS)+2,'descriptor page writes '+count.total+' for a gap of '+N+' rows (bound '+(Math.ceil(N/ROWS)+2)+')');
  assert.equal(x.get('key:'+N),'v'+N);assert.equal(x.get('key:0'),'v0');assert.equal(x.get('key:'+(N-1)),'v'+(N-1));
  for(let r=0;r<N;r++)assert.equal(rows.get(r),undefined,'row '+r+' vacant');
  x.close();l.close();
});

test('(a) GAP-WRITES logical index: the first physical member after N >= 1,000 resident row ids writes the gap once per page (at most ceil(N/64)+2 page writes)',ctx=>{
  const {l,rt,ix,rows,count,N,members}=logicalGap();
  ctx.diagnostic('logical N='+N+' descriptor page writes='+count.total+' (append '+count.append+', overwrite '+count.overwrite+') bound='+(Math.ceil(N/ROWS)+2));
  assert.ok(N>=1000&&N>3*ROWS,'precondition: the gap spans several pages (N='+N+')');
  assert.equal(rows.length,N+1);assert.equal(rows.activeCount,1);assert.equal(members,N+1,'every earlier member was resident');
  assert.ok(count.total<=Math.ceil(N/ROWS)+2,'descriptor page writes '+count.total+' for a gap of '+N+' rows (bound '+(Math.ceil(N/ROWS)+2)+')');
  assert.equal(ix.has('f8:ns','member-'+N),true);assert.equal(ix.has('f8:ns','member-0'),true);assert.equal(ix.size('f8:ns'),N+1);
  rt.close();l.close();
});

test('(b) EQUIVALENT: the gap written by the index equals the per-row loop on a second PagedLogicalRows (page file bytes, length, activeCount, get of every row)',()=>{
  const {l,x,rows,N}=sourceGap();
  const ol=new OwnerMemoryLedger({stage3A:true}),loop=new PagedLogicalRows(temp(),ol);
  for(let r=0;r<N;r++)assert.equal(loop.appendVacant(),r);
  loop.set(N,rows.get(N));
  assert.ok(pageFile(rows).equals(pageFile(loop)),'byte-identical page files');
  assert.deepEqual([rows.length,rows.activeCount,rows.file.length],[loop.length,loop.activeCount,loop.file.length]);
  assert.deepEqual(allRows(rows),allRows(loop),'get() for every row');
  loop.close();ol.close();x.close();l.close();
});

test('(b) EQUIVALENT: appendVacantTo against the per-row loop over partial, aligned, no-op and hash-slab-crossing shapes',()=>{
  // [rows set first, target]: inside the first page, page-aligned starts and ends, target at or below length (no-op), and a
  // gap crossing the first 128-page hash slab (8,192 rows).
  for(const [before,target] of [[0,0],[0,1],[0,64],[0,65],[10,10],[10,5],[10,63],[10,64],[10,1000],[64,64],[64,200],[63,8192+70]]){
    const lb=new OwnerMemoryLedger({stage3A:true}),ll=new OwnerMemoryLedger({stage3A:true});
    const batch=new PagedLogicalRows(temp(),lb),loop=new PagedLogicalRows(temp(),ll);
    for(const p of [batch,loop])for(let r=0;r<before;r++)p.set(r,descriptor(r));
    batch.appendVacantTo(target);while(loop.length<target)loop.appendVacant();
    batch.set(batch.length,descriptor(9999));loop.set(loop.length,descriptor(9999));
    const at=JSON.stringify([before,target]);
    assert.ok(pageFile(batch).equals(pageFile(loop)),'byte-identical page files '+at);
    assert.deepEqual(shape(batch),shape(loop),'length, activeCount, metrics, backing version '+at);
    assert.deepEqual(allRows(batch),allRows(loop),'get() for every row '+at);
    batch.close();loop.close();lb.close();ll.close();
  }
  const lb=new OwnerMemoryLedger({stage3A:true}),p=new PagedLogicalRows(temp(),lb);
  for(const bad of [1.5,Number.NaN,2**53,'5'])assert.deepEqual(code(thrown(()=>p.appendVacantTo(bad))),['RecordStoreError','READ_UNAVAILABLE',{reason:'FACTS_UNAVAILABLE'}],'unsafe target '+String(bad)+' refused');
  assert.equal(p.length,0);p.close();lb.close();
});

/** The k-th fs.writeSync from here fails with ENOSPC. */
function failWrite(k){
  const require=createRequire(import.meta.url),cjs=require('node:fs'),real=cjs.writeSync;let n=0;
  cjs.writeSync=function(){if(++n===k)throw Object.assign(new Error('ENOSPC: no space left on device'),{code:'ENOSPC',errno:-28,syscall:'write'});return real.apply(this,arguments);};
  syncBuiltinESMExports();
  return ()=>{cjs.writeSync=real;syncBuiltinESMExports();};
}
test('(c) FAULT: the 3rd page write fails (ENOSPC) during a fill: WORK_SPACE_UNAVAILABLE; length is the two pages fully written; every row below it answers',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),p=new PagedLogicalRows(temp(),l);
  for(let r=0;r<10;r++)p.set(r,descriptor(r));
  const restore=failWrite(3);let error;try{error=thrown(()=>p.appendVacantTo(10+4*ROWS+5));}finally{restore();}
  assert.deepEqual(code(error),['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_SPACE_UNAVAILABLE',token:'ENOSPC'}],'the write fault surfaces with its code');
  assert.equal(p.length,2*ROWS,'length: the rows on the pages fully written (page 0 overwritten, page 1 appended)');
  assert.equal(p.file.length,2*PAGE);assert.equal(p.activeCount,10);
  const got=thrown(()=>allRows(p));assert.equal(got,undefined,'get() answers every row below length: '+(got?.detail?.reason??''));
  assert.deepEqual(allRows(p),[...Array.from({length:10},(_,r)=>descriptor(r)),...Array(2*ROWS-10).fill(undefined)]);
  p.close();l.close();
});
test('(c) FAULT: the 3rd dependency update fails during a fill: its code surfaces; length is the rows on the pages written and accounted; every row below it answers',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),p=new PagedLogicalRows(temp(),l);
  for(let r=0;r<10;r++)p.set(r,descriptor(r));
  const real=p.file.setDependencyLiveBytes;let n=0;
  p.file.setDependencyLiveBytes=function(bytes){if(++n===3)throw new RecordStoreError('FACTS_UNAVAILABLE','DEPENDENCY_FAULT');return real.call(this,bytes);};
  const error=thrown(()=>p.appendVacantTo(10+4*ROWS+5));p.file.setDependencyLiveBytes=real;
  assert.deepEqual(code(error),['RecordStoreError','READ_UNAVAILABLE',{reason:'FACTS_UNAVAILABLE',token:'DEPENDENCY_FAULT'}],'the dependency fault surfaces with its code');
  assert.equal(p.length,2*ROWS,'length: the rows on the two pages written and accounted before the failed update');
  const got=thrown(()=>allRows(p));assert.equal(got,undefined,'get() answers every row below length: '+(got?.detail?.reason??''));
  assert.deepEqual(allRows(p),[...Array.from({length:10},(_,r)=>descriptor(r)),...Array(2*ROWS-10).fill(undefined)]);
  p.close();l.close();
});

test('(d) D7: option off (no stage 3A): no resident tier, the batch is never called, one descriptor page write per row (about N)',ctx=>{
  const proto=PagedLogicalRows.prototype,had=Object.hasOwn(proto,'appendVacantTo'),real=proto.appendVacantTo;let calls=0;
  proto.appendVacantTo=function(...a){calls++;return real.apply(this,a);};
  try{
    const N=1536,l=withArena(ARENA,()=>new OwnerMemoryLedger()),[x]=withArena(ARENA,()=>[new SourceIntentIndex(temp(),l,noop,noop,()=>l.refuse())]);
    assert.equal(x.residentCensus(),undefined,'no resident tier without stage 3A');
    const count=countWrites(x.rows);for(let i=0;i<=N;i++)x.set('key:'+i,'v'+i);
    ctx.diagnostic('option off: source-intent descriptor page writes='+count.total+' for '+(N+1)+' rows');
    assert.equal(count.total,N+1,'one page write per row');assert.equal(x.rows.length,N+1);assert.equal(x.get('key:'+N),'v'+N);x.close();l.close();
    const ol=withArena(ARENA,()=>new OwnerMemoryLedger()),state=createOrdinaryReplayState(FORMAT2);
    withArena(ARENA,()=>installEntityRuntime(state,{memoryLedger:ol,tempParent:temp(),keepMemoryLedgerOpen:true}));
    const rt=entityRuntime(state),ix=rt.index,lc=countWrites(ix.rows);
    for(let i=0;i<=N;i++){ix.begin();ix.set('f8:ns','member-'+i);ix.commit();}
    ctx.diagnostic('option off: logical descriptor page writes='+lc.total+' for '+(N+1)+' rows');
    assert.equal(lc.total,N+1,'one page write per row');assert.equal(ix.rows.length,N+1);rt.close();ol.close();
    assert.equal(calls,0,'appendVacantTo never called with option off');
  }finally{if(had)proto.appendVacantTo=real;else delete proto.appendVacantTo;}
});
