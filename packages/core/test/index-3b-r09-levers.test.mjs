// MEM-01 3B commit 13 (index levers on stage-3A owners: an 8-byte selector hash, right-edge page fill, an instance page for
// spilled-page reads; the page chunks came with commit S4). Option-off owners keep 16-byte selector hashes, midpoint
// splits and their reads (D7). Builder (Claude), 20 Nov 2026. Rows:
//  SELECTOR    a stage-3A owner's default-hash selector keeps 8 bytes of SHA-256 and the row (12-byte entries, 341 per
//              page, redistribution floor 227); option-off and supplied hashes keep 16 (20-byte entries, 204, 136). Seeded
//              model (seed printed; IRONTRELLIS_TEST_R09_SEED) of inserts, finds and deletes against a Map, with every
//              8-byte hash forced equal (the full comparator decides every tie) and with real hashes; fewer pages.
//  RIGHT-EDGE  ascending inserts into a stage-3A order index leave every page but the last full (at least 90% of capacity
//              overall, at scale); option-off (midpoint split) about half. Random inserts and deletes on a right-edge
//              index keep the order, ranks and range starts of a sorted model. A stage-3A runtime's logical order and
//              record-store key index fill their pages under ascending inserts.
//  SCRATCH     a spilled page is read into the tier's own page (WorkFile.readInto; no WorkFile.read); a read nested in
//              another read's use() takes its own page, so the outer view is intact; a changed spilled byte still refuses;
//              the page is shown with the tier's buffers and dropped at close.
// Red on the parent (commit 12): no hashBytes, no right-edge fill, spilled pages read with WorkFile.read.
// Contrast mutant (receipts): right-edge fill ignored (midpoint split): RIGHT-EDGE red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SelectorIndex} from '../src/selector-index.ts';
import {CompactOrderIndex} from '../src/s1/compact-order-index.ts';
import {ResidentArena,ResidentRows} from '../src/resident-rows.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'levers-r09-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
const SEED=Number(process.env.IRONTRELLIS_TEST_R09_SEED??Math.floor(Math.random()*2**31));
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const outcome=fn=>{try{return {value:fn()};}catch(e){return {error:e?.message??String(e)};}};

test('SELECTOR: 8-byte hashes on a stage-3A default-hash instance (12-byte entries, 341 per page), 16 elsewhere; seeded model with forced ties; fewer pages',ctx=>{
  ctx.diagnostic('R09 selector seed '+SEED);
  const on=new OwnerMemoryLedger({stage3A:true}),off=new OwnerMemoryLedger();
  const a=new SelectorIndex(undefined,on),b=new SelectorIndex(undefined,off),c=new SelectorIndex(k=>createHash('sha256').update(k).digest().subarray(0,16),on);
  assert.deepEqual([a.hashBytes,a.entryBytes,a.pageCapacity],[8,12,341],'stage-3A default hash');
  assert.deepEqual([b.hashBytes,b.entryBytes,b.pageCapacity],[16,20,204],'option-off (D7)');
  assert.deepEqual([c.hashBytes,c.entryBytes,c.pageCapacity],[16,20,204],'a supplied hash keeps its 16 bytes');
  for(const [label,make] of [['real hashes',()=>new SelectorIndex(undefined,on)],['forced equal 8-byte hashes',()=>new SelectorIndex(()=>Buffer.alloc(8,7),on,undefined,8)]]){
    const random=rng(SEED+label.length),x=make(),keys=[],model=new Map();
    const full=(row,key)=>Buffer.compare(Buffer.from(keys[row]),key);
    for(let i=0;i<(label==='real hashes'?6000:1500);i++){
      const k='key:'+Math.floor(random()*2500),r=random();
      if(r<0.55){const row=keys.length;keys.push(k);const got=outcome(()=>x.insert(Buffer.from(k),row,full));const want=model.has(k)?{error:'DUPLICATE_SELECTOR_KEY'}:{value:undefined};assert.deepEqual(got,want,label+' insert '+i);if(!model.has(k))model.set(k,row);}
      else if(r<0.75){const got=x.delete(Buffer.from(k),full);assert.equal(got,model.get(k),label+' delete '+i);model.delete(k);}
      else assert.equal(x.find(Buffer.from(k),full),model.get(k),label+' find '+i);
    }
    assert.equal(x.size,model.size);for(const [k,row] of model)assert.equal(x.find(Buffer.from(k),full),row);
    const fill=x.pageFill();assert.ok(fill.slice(0,-1).every(n=>n>=227||fill.length<=3),label+': non-root pages keep the floor: '+fill.join(','));
  }
  const keys=Array.from({length:8000},(_,i)=>'k'+i),full=(row,key)=>Buffer.compare(Buffer.from(keys[row]),key);
  for(const [i,k] of keys.entries()){a.insert(Buffer.from(k),i,full);b.insert(Buffer.from(k),i,full);}
  ctx.diagnostic('8,000 keys: stage-3A '+a.pageCount+' pages, option-off '+b.pageCount);
  assert.ok(a.pageCount<=Math.ceil(b.pageCount*0.66),'8-byte entries take at most two thirds of the pages');
  for(const x of [a,b,c])x.clear();on.close();off.close();
});

test('RIGHT-EDGE: ascending inserts fill every page but the last on a stage-3A order index (at least 90%); midpoint split about half; random operations equal a sorted model',ctx=>{
  const key=n=>{const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b;};
  const full=(row,k)=>Buffer.compare(key(row),k);
  const occupancy=x=>x.size/(x.pageCount*x.capacity);
  const edge=new CompactOrderIndex(8,{rightEdgeFill:true}),mid=new CompactOrderIndex(8);
  for(let n=0;n<50000;n++){edge.insert(key(n),n,full);mid.insert(key(n),n,full);}
  ctx.diagnostic('50,000 ascending: right-edge '+(100*occupancy(edge)).toFixed(1)+'% in '+edge.pageCount+' pages, midpoint '+(100*occupancy(mid)).toFixed(1)+'% in '+mid.pageCount);
  assert.ok(occupancy(edge)>=0.9,'right-edge fill: at least 90% of capacity');
  assert.ok(edge.pageFill().slice(0,-1).every(n=>n===edge.capacity),'every page but the last is full');
  assert.ok(occupancy(mid)<0.6,'contrast: the midpoint split leaves about half');
  assert.deepEqual([...edge.rows()],[...mid.rows()]);
  const random=rng(SEED),x=new CompactOrderIndex(8,{rightEdgeFill:true}),model=[];
  for(let i=0;i<20000;i++){const n=Math.floor(random()*4000),r=random(),at=model.indexOf(n);
    if(r<0.6){if(at<0){x.insert(key(n),n,full);model.push(n);model.sort((p,q)=>p-q);}else assert.throws(()=>x.insert(key(n),n,full),{message:'DUPLICATE_COMPACT_INDEX_KEY'});}
    else if(r<0.85){assert.equal(x.delete(key(n),full),at<0?undefined:n);if(at>=0)model.splice(at,1);}
    else{assert.equal(x.rank(key(n),full),model.filter(v=>v<n).length);assert.deepEqual([...x.rowsFrom(key(n),full,true)].slice(0,3),model.filter(v=>v>=n).slice(0,3));}
    if(i%2000===0)assert.deepEqual([...x.rows()],model,'seed '+SEED+' op '+i);}
  assert.deepEqual([...x.rows()],model);
  for(const o of [edge,mid,x])o.clear();
});

test('RIGHT-EDGE in a runtime: a stage-3A logical order and record-store key index fill their pages under ascending inserts; option-off keeps the midpoint split',()=>{
  const make=stage3A=>{const l=new OwnerMemoryLedger(stage3A?{stage3A:true}:{}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});const rt=entityRuntime(state);return {l,rt};};
  const fill=x=>x.size/(x.pageCount*x.capacity);
  const out={};
  for(const stage3A of [true,false]){
    const {l,rt}=make(stage3A);
    for(let i=0;i<3000;i++){rt.begin();rt.index.set('names','n'+String(i).padStart(6,'0'));rt.store.put('agent','agent:'+String(i).padStart(6,'0'),{id:i});rt.commit();}
    out[stage3A?'on':'off']={order:fill(rt.index.order),edge:rt.index.order.rightEdgeFill,lookup:rt.index.lookup.hashBytes,storeIndexBytes:rt.store.metrics().orderedIndexAllocatedBytes};
    rt.close();l.close();
  }
  assert.deepEqual([out.on.edge,out.off.edge,out.on.lookup,out.off.lookup],[true,false,8,16],JSON.stringify(out));
  assert.ok(out.on.order>=0.9,'stage-3A logical order: '+out.on.order);
  assert.ok(out.off.order<0.6,'option-off logical order (midpoint): '+out.off.order);
  assert.ok(out.on.storeIndexBytes<=0.6*out.off.storeIndexBytes,'record-store key index: about half the page bytes: '+JSON.stringify(out));
});

test('SCRATCH: a spilled page is read into the tier\'s own page (readInto, no read); a nested read takes its own page; a changed byte still refuses; dropped at close',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),dir=temp(),arena=new ResidentArena(4*4096);
  const rows=new ResidentRows(arena,'LOGICAL_INDEX_CHECKSUM',undefined,{tempParent:dir,ledger:l});
  const value=i=>Buffer.from(('scratch-row '+i+' ').repeat(30));
  // the spill file's descriptor: the write of whole pages that carries the rows' marker.
  const require=createRequire(import.meta.url),cjs=require('node:fs'),realWrite=cjs.writeSync,fds=new Set();
  cjs.writeSync=function(f,buf,off,len){if(ArrayBuffer.isView(buf)&&typeof off==='number'&&typeof len==='number'&&len%4096===0&&len>0&&Buffer.from(buf.buffer,buf.byteOffset+off,len).includes('scratch-row'))fds.add(f);return realWrite.apply(this,arguments);};
  syncBuiltinESMExports();
  let n=0;try{for(;n<200&&rows.census().spilledPages<4;n++)assert.ok(rows.admit(n,value(n)),'admitted '+n);}finally{cjs.writeSync=realWrite;syncBuiltinESMExports();}
  assert.ok(rows.census().spilledPages>=2,'pages spilled');assert.equal(rows.scratchBytes,4096,'the read page is made with the spill file');
  assert.ok([...rows.buffers()].some(b=>b.length===4096&&b.byteOffset===0&&b.buffer.byteLength===4096),'shown with the tier\'s buffers');
  const spilled=[];for(let i=0;i<n;i++)if(rows.isSpilled(i))spilled.push(i);
  const [p,q]=[spilled[0],spilled.at(-1)];assert.ok(p!==undefined&&q!==undefined&&p!==q);
  const realRead=WorkFile.prototype.read,realInto=WorkFile.prototype.readInto;let reads=0,intos=0;
  WorkFile.prototype.read=function(...a){reads++;return realRead.apply(this,a);};WorkFile.prototype.readInto=function(...a){intos++;return realInto.apply(this,a);};
  try{
    for(const i of spilled)assert.ok(rows.read(i,b=>b.equals(value(i))),'row '+i);
    assert.equal(reads,0,'no WorkFile.read for a spilled page');assert.ok(intos>=spilled.length);
    const nested=rows.read(p,outer=>{const before=Buffer.from(outer);const inner=rows.read(q,b=>Buffer.from(b));return {outerIntact:outer.equals(before)&&outer.equals(value(p)),inner:inner.equals(value(q))};});
    assert.deepEqual(nested,{outerIntact:true,inner:true},'the nested read used its own page');
  }finally{WorkFile.prototype.read=realRead;WorkFile.prototype.readInto=realInto;}
  // a changed byte in a spilled page still refuses at its next use.
  assert.equal(fds.size,1,'the spill file');const [fd]=fds;
  {const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,20);b[0]^=0x20;fs.writeSync(fd,b,0,1,20);}
  const changedAt=spilled.find(i=>outcome(()=>rows.read(i,b=>b.equals(value(i)))).error!==undefined);
  assert.notEqual(changedAt,undefined,'a read of the changed page refuses');
  assert.equal(outcome(()=>rows.read(changedAt,()=>true)).error,'LOGICAL_INDEX_CHECKSUM');
  {const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,20);b[0]^=0x20;fs.writeSync(fd,b,0,1,20);}  // restored: the close sweep passes
  rows.close();assert.equal(rows.scratchBytes,0,'dropped at close');assert.deepEqual([...rows.buffers()],[]);l.poison?.();l.close();
});
