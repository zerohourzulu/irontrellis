// MEM-01 3B slice-A review, finding Medium 5 (REVIEW-3B-SLICE-A-01): a suspended or abandoned order-index cursor must not
// retain whole chunks or make later work copy pages, and a failed private copy must not break the store's cleanup.
// Rows:
//  SUSPENDED  a rows() cursor suspended across clear() and a re-fill that reuses the pool's slots keeps returning its
//             own rows (1, 2, ...), while the original chunks are collectible (the copied pages keep no lease link).
//  MERGE      a rowsFrom() cursor suspended across deletes that empty and merge pages keeps returning the right rows.
//  ABANDONED  a rowsFrom() cursor dropped after one step (no return()), counted from the FIRST clear() on: that clear
//             copies only the one page the cursor stands on (4,096 bytes, one copy), and page releases and the clear of
//             the next directory copy nothing. The narrower promise, measured: a suspended or abandoned rowsFrom() cursor
//             costs at most one private 4 KiB page copy, once (when its page leaves the index), never more. An abandoned
//             cursor cannot be told from a suspended one that will resume (JavaScript gives no synchronous signal; a
//             finalizer runs only after a collection), and a resuming cursor reads the rest of that page, so that one
//             copy is kept: keeping the page's chunk instead would hold 16 pages (64 KiB) alive, the retention SUSPENDED
//             forbids.
//  ROWS       the same measure for rows(), which keeps reading the page list it started with after a clear(): the first
//             clear copies the pages it has not finished and nothing later; pages it has passed are emptied, not copied.
//             Measured on 800 rows (10 pages): a cursor suspended (or dropped) at its first row costs 10 copies (40,960
//             bytes); one suspended on the last page costs 1 copy (4,096 bytes). It reads its own rows from the copies.
//  PORT       the shipped single-value consumer (five-runtime-ports latestTenureNumber, through the entity runtime's
//             logical index) closes its cursor: clearing the index afterwards copies no page.
//  CLOSE      a store closed with a keys() cursor suspended, while the 4 KiB copy allocation fails: the close completes and
//             releases every body slab (a repeated close too); the suspended cursor refuses its next step. A store whose
//             work file fails to close still releases its bodies and throws that file error.
// Red on the parent (M3 commit): SUSPENDED keeps all three original chunks alive; ABANDONED and PORT copy every page;
// CLOSE throws the allocation failure and keeps the 4,096-byte body through a repeated close.
// Red on the parent (c90b4762 + the M4 residual commit; VERIFY-3B-SLICE-A-01 M5 residual): ABANDONED counts 10 copies on the
// first clear (every page of the directory), where the reviewer saw them.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import v8 from 'node:v8';
import vm from 'node:vm';
import {CompactOrderIndex} from '../src/s1/compact-order-index.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {tracked} from './support/tmp.mjs';
v8.setFlagsFromString('--expose-gc');
const gc=vm.runInNewContext('gc');
const tick=()=>new Promise(r=>setTimeout(r,5));
async function collect(){for(let i=0;i<6;i++){await tick();gc();}await tick();}
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-fix-m5-')));
const key=i=>{const b=Buffer.alloc(4);b.writeUInt32BE(i);return b;},full=(r,q)=>r-q.readUInt32BE();
/** Counts private 4 KiB page copies (CompactOrderIndex copies a page with page.copy(target), one argument). */
function countCopies(run){let copies=0;const copy=Buffer.prototype.copy;
  Buffer.prototype.copy=function(...args){if(this.length===4096&&args.length===1&&args[0]?.length===4096)copies++;return copy.apply(this,args);};
  try{run();}finally{Buffer.prototype.copy=copy;}return copies;}

test('SUSPENDED: a rows() cursor across clear() and slot reuse reads its own rows; the original chunks are collectible',async()=>{
  const idx=new CompactOrderIndex();for(let i=0;i<800;i++)idx.insert(key(i),i,full);
  const chunks=[...idx.privateMemoryBuffers()].map(b=>new WeakRef(b.buffer));
  const it=idx.rows();assert.equal(it.next().value,0);
  idx.clear();for(let i=0;i<800;i++)idx.insert(key(5000+i),5000+i,full);
  await collect();
  const read=[];for(let i=0;i<5;i++)read.push(it.next().value);
  const observed={originalChunks:chunks.length,alive:chunks.filter(r=>r.deref()!==undefined).length,read,size:idx.size};
  it.return();
  assert.deepEqual(observed,{originalChunks:3,alive:0,read:[1,2,3,4,5],size:800});
  idx.clear();
});

test('MERGE: a rowsFrom() cursor whose page is merged away and whose slots are reused reads only rows it was given',()=>{
  // Control (passes on the parent too): the S4 private copy at a merge, kept by the directory-scoped count.
  const idx=new CompactOrderIndex();for(let i=0;i<1000;i++)idx.insert(key(i),i,full);
  const it=idx.rowsFrom(key(100),full,true);assert.equal(it.next().value,100);
  for(let i=0;i<900;i++)if(i!==100&&i%5!==0)idx.delete(key(i),full);
  for(let i=0;i<600;i++)idx.insert(key(5000+i),5000+i,full);
  const read=[];for(let n=0;n<20;n++){const step=it.next();if(step.done)break;read.push(step.value);}
  it.return();
  assert.ok(read.length>0);
  assert.ok(read.every(v=>v<1000),'no value from a reused slot or poison: '+read.join(','));
  assert.ok(read.every((v,i)=>i===0||v>read[i-1]),'ascending');
  assert.deepEqual([...idx.rowsFrom(key(100),full,true)].slice(0,4),[100,105,110,115]);
  idx.clear();
});

test('ABANDONED: a rowsFrom() cursor dropped without return() costs one page copy at the first clear() and none after',()=>{
  const idx=new CompactOrderIndex();for(let i=0;i<800;i++)idx.insert(key(i),i,full);
  const pages=idx.pageCount;
  idx.rowsFrom(key(0),full,true).next();
  const first=countCopies(()=>idx.clear());
  for(let i=0;i<800;i++)idx.insert(key(i),i,full);
  const later=countCopies(()=>{for(let i=0;i<800;i++)if(i%3!==0)idx.delete(key(i),full);idx.clear();});
  assert.deepEqual({pages,first,firstBytes:first*4096,later},{pages:10,first:1,firstBytes:4096,later:0},
    'the first clear copies only the page the cursor stands on; the next directory copies nothing');
});

for(const [stop,copies] of [[0,10],[797,1]])
test('ROWS: a rows() cursor suspended at row '+stop+' costs a copy of each page it has not finished ('+copies+'), at the first clear() only',()=>{
  const idx=new CompactOrderIndex();for(let i=0;i<800;i++)idx.insert(key(i),i,full);
  const pages=idx.pageCount,it=idx.rows();for(let i=0;i<stop;i++)it.next();assert.equal(it.next().value,stop);
  const first=countCopies(()=>idx.clear());
  for(let i=0;i<800;i++)idx.insert(key(i),i,full);
  const later=countCopies(()=>{for(let i=0;i<800;i++)if(i%3!==0)idx.delete(key(i),full);idx.clear();});
  // the cursor still reads its own rows from the copies
  const read=[];for(let i=0;i<2;i++)read.push(it.next().value);
  it.return();
  assert.deepEqual({pages,first,firstBytes:first*4096,later,read},{pages:10,first:copies,firstBytes:copies*4096,later:0,read:[stop+1,stop+2]});
});

test('PORT: latestTenureNumber closes its logical-index cursor (no page copy at the next clear)',async()=>{
  const {createOrdinaryReplayState}=await import('../src/state.ts');const {FORMAT2}=await import('../src/s1/foundation.ts');
  const {installEntityRuntime,entityRuntime}=await import('../src/entity-runtime.ts');const {fivePorts}=await import('../src/five-runtime-ports.ts');
  const s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{tempParent:temp()});const rt=entityRuntime(s);
  const name=JSON.stringify(['five','roleLatest','agent:a']);
  rt.begin();rt.index.set(name,'7');for(let i=0;i<300;i++)rt.index.set('filler',String(i));rt.commit();
  const n=fivePorts(rt).latestTenureNumber('agent:a');
  const copies=countCopies(()=>rt.index.order.clear());
  rt.close();
  assert.deepEqual({n,copies},{n:7,copies:0});
});

test('CLOSE: a failed private copy during close never keeps a body slab; the suspended cursor refuses its next step',()=>{
  const store=new CompactRecordStore({tempParent:temp(),bodyBudgetBytes:4096,slabBytes:4096});
  for(let i=0;i<12;i++)store.put('agent','a'+i,{i});
  const it=store.keys();it.next();
  const before=[...store.privateBodyBuffers()].map(b=>b.length);
  const alloc=Buffer.alloc;let failed=false;
  Buffer.alloc=function(n,...args){if(n===4096&&!failed){failed=true;throw Error('PROBE_ALLOC');}return alloc.call(this,n,...args);};
  let error=null;try{store.close();}catch(e){error=e.message;}finally{Buffer.alloc=alloc;}
  const after=[...store.privateBodyBuffers()].map(b=>b.length);
  let repeat=null;try{store.close();}catch(e){repeat=e.message;}
  let next=null;try{it.next();}catch(e){next=e.message;}
  try{it.return();}catch{}
  assert.deepEqual({before,failed,error,after,repeat,afterRepeat:[...store.privateBodyBuffers()].length,nextRefused:next!==null},
    {before:[4096],failed:true,error:null,after:[],repeat:null,afterRepeat:0,nextRefused:true});
});

test('CLOSE: a work file that fails to close still leaves no body slab; its error is thrown once',()=>{
  const store=new CompactRecordStore({tempParent:temp(),bodyBudgetBytes:4096,slabBytes:4096});
  for(let i=0;i<40;i++)store.put('agent','a'+i,{i,pad:'p'.repeat(200)});
  const close=WorkFile.prototype.close;let thrown=false;
  WorkFile.prototype.close=function(){const r=close.call(this);if(!thrown){thrown=true;throw Error('FILE_CLOSE');}return r;};
  let error=null;try{store.close();}catch(e){error=e.message;}finally{WorkFile.prototype.close=close;}
  let repeat=null;try{store.close();}catch(e){repeat=e.message;}
  assert.deepEqual({thrown,error,bodies:[...store.privateBodyBuffers()].length,repeat},{thrown:true,error:'FILE_CLOSE',bodies:0,repeat:null});
});
