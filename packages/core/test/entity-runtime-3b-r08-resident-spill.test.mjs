// MEM-01 3B commit 10 (3B-IMPL-NOTE-01 row 3B-R08 "Overflow spills whole runs; digest, generation and length stay in memory
// and are checked at every use"; RULINGS-08 3(c) "A spill is authenticated against in-process commitments ... validating
// disk bytes on every use of writable backing"; RULINGS-09 Q5; RULINGS-07 D41; Coordinator c7 Q3, Q7). When an owner's
// arena is full, an index writes its oldest resident record pages, a run of up to 16, to its own spill file (a private work
// file in the seal registry) with one append; for each page its file offset, bytes used, the spill generation of that index
// instance and the SHA-256 of [domain, generation, page id, bytes used, page] stay in memory. Every use of a spilled record
// reads its whole page and checks it first; no copy is kept. Builder (Claude), 20 Nov 2026. Rows:
//  F1 SPILL     seeded model tests (seed printed; IRONTRELLIS_TEST_R08_SPILL_SEED) of a source-intent index and of the logical
//               index on a six-page arena, against the fcab393 classes: every answer equal after every operation, with
//               runs spilled and spilled records read back (pinned).
//  TAMPER       logical rows: after warming (the spilled rows read once), one byte of a spilled page changed in the file:
//               the next use refuses LOGICAL_INDEX_CHECKSUM, and so does every use after it (no warm answer); restored,
//               the rows answer again. Source-intent rows, and the counter table over them: SOURCE_INDEX_CHECKSUM.
//  SWAP         a spilled page's bytes copied over another spilled page of the same file (each internally valid): both
//               refuse (the digest binds the page id and the generation); a truncated spill file: WORK_FILE_MISMATCH at the
//               read, as on the physical path.
//  SEAL         a stage-3A runtime with spilled rows: the spill file is in the seal registry (APPEND) and in the owner's
//               claims; OPEN and CLOSE pass and the owner seals. A spilled page changed in the file and left changed, never
//               read again: the CLOSE sweep refuses WORK_FILE_MISMATCH and the owner does not seal (NOT_SEALED: nothing is
//               published, the publication gate takes SEALED only). Changed and restored before CLOSE: SEALED.
//  COMPACT      rows rewritten again and again after they spilled: pages of the spill file die and the file is compacted
//               (live pages copied and checked, new generation), so it stays within twice its live pages plus 64 KiB; the
//               answers equal the fcab393 class. A dead byte changed in the old file refuses WORK_FILE_MISMATCH at the
//               RETIRE before the switch (nothing switched); a live spilled page changed refuses SOURCE_INDEX_CHECKSUM at
//               its copy.
//  INDEX-COMPACT the index itself compacts (deletes) while a dead page of its spill file is changed: WORK_FILE_MISMATCH at
//               the RETIRE before the switch, nothing switched.
//  BLIND-2      the D41 trace on the spilled tier (integrity matrix: transient private byte restored before reload and
//               seal): a second member of a namespace is inserted while the page of its first member is spilled and
//               changed: the in-memory order decides, no spilled page is read; restored, both are listed and the owner
//               seals; left changed: LOGICAL_INDEX_CHECKSUM at the first read and WORK_FILE_MISMATCH at CLOSE.
// Red on the parent (commit 9): no spill (a full arena sends rows to the physical path; no spill file, no spilled rows).
// Contrast mutant (receipts): a spilled page kept after its first checked load and answered from memory later (a warm
// answer over writable spilled bytes) makes TAMPER and SWAP red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {CounterTier} from '../src/counter-tier.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {SourceIntentIndex as HeadSourceIntentIndex} from './support/fcab393/source-intent-index.ts';
import {LogicalIndex as HeadLogicalIndex} from './support/fcab393/logical-index.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_ORACLEWF = process.platform === "win32" && "the frozen work-file copy used as the oracle (test/support/fcab393, aa004ae) predates Windows work files and refuses there";

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'resident-spill-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
const restoreSeams=()=>setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
function withArena(bytes,build){setLedgerSeamsForTests({...(DENSE?{denseAudit:true}:{}),residentRowBytes:bytes});try{return build();}finally{restoreSeams();}}
const PAGE=4096,SMALL=6*PAGE;
const noop=()=>{};
const outcome=fn=>{try{return {value:fn()};}catch(e){return {error:e?.message??String(e)};}};
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const SEED=Number(process.env.IRONTRELLIS_TEST_R08_SPILL_SEED??Math.floor(Math.random()*2**31));
/** The descriptors of the spill files: every write of whole pages that carries marker text (a spill run). */
function spillFds(marker){
  const require=createRequire(import.meta.url),cjs=require('node:fs'),real=cjs.writeSync,fds=new Set();
  cjs.writeSync=function(f,buf,off,len){if(ArrayBuffer.isView(buf)&&typeof off==='number'&&typeof len==='number'&&len%PAGE===0&&len>0&&Buffer.from(buf.buffer,buf.byteOffset+off,len).includes(marker))fds.add(f);return real.apply(this,arguments);};
  syncBuiltinESMExports();
  return {fds,restore(){cjs.writeSync=real;syncBuiltinESMExports();}};
}
const fileOf=fd=>{const size=fs.fstatSync(fd).size,b=Buffer.alloc(size);fs.readSync(fd,b,0,size,0);return b;};
const flipAt=(fd,at)=>{const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,at);b[0]^=0x20;fs.writeSync(fd,b,0,1,at);};
/** The offset in its spill file of the first copy of text, and that file's descriptor. */
function locate(fds,text){for(const fd of fds){const at=fileOf(fd).indexOf(Buffer.from(text));if(at>=0)return {fd,at};}return undefined;}

test('F1 SPILL: seeded models on a six-page arena (source-intent and logical) against the fcab393 classes, with runs spilled and read back',{ skip: WIN_SKIP_ORACLEWF }, ctx=>{
  ctx.diagnostic('R08 spill model seed '+SEED);
  const random=rng(SEED),pick=a=>a[Math.floor(random()*a.length)];
  const keys=Array.from({length:400},(_,i)=>'key:'+i+':'+'p'.repeat(i%40));
  const l=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true})),hl=new OwnerMemoryLedger();
  const [x]=withArena(SMALL,()=>[new SourceIntentIndex(temp(),l,noop,noop,()=>l.refuse())]),h=new HeadSourceIntentIndex(temp(),hl,noop,noop,()=>hl.refuse());
  for(let i=0;i<3000;i++){
    const r=random(),k=pick(keys),v='v'+Math.floor(random()*1e6)+'.'.repeat(Math.floor(random()*240));
    const step=fn=>assert.deepEqual(outcome(()=>fn(x)),outcome(()=>fn(h)),'source-intent seed '+SEED+' op '+i);
    if(r<0.45)step(m=>{m.set(k,v);return m.size;});else if(r<0.6)step(m=>m.delete(k));else if(r<0.9)step(m=>[m.get(k),m.has(k)]);
    else{const k2=pick(keys);step(m=>{const out=[];let n=0;for(const e of m.entries()){out.push(e);if(++n===3){m.delete(k);m.set(k2,v);}}return out;});}
  }
  const cs=x.residentCensus();ctx.diagnostic('source-intent census '+JSON.stringify(cs));
  assert.ok(cs.spillRuns>0&&cs.spilledPages>0&&cs.spilledReads>0,'runs spilled and spilled records read');
  assert.deepEqual([...x.entries()],[...h.entries()]);x.close();h.close();l.close();hl.close();
  const ol=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true})),st=createOrdinaryReplayState(FORMAT2);
  withArena(SMALL,()=>installEntityRuntime(st,{memoryLedger:ol,tempParent:temp(),keepMemoryLedgerOpen:true}));
  const rt=entityRuntime(st),ix=rt.index,gl=new OwnerMemoryLedger(),g=new HeadLogicalIndex(gl,temp()),names=Array.from({length:30},(_,i)=>'spill:ns:'+i);
  for(let e=0;e<300;e++){
    const ops=[];for(let i=1+Math.floor(random()*6);i>0;i--)ops.push([random()<0.75?'set':'delete',pick(names),'member-'+Math.floor(random()*12)+'-'+'q'.repeat(30)]);
    const enumerate=random()<0.3?pick(names):undefined,discard=random()<0.1;
    const outs=[ix,g].map(m=>outcome(()=>{m.begin();for(const [op,n,k] of ops)op==='set'?m.set(n,k):m.delete(n,k);
      let seen;if(enumerate!==undefined){seen=[];for(const k of m.keys(enumerate)){seen.push(k);if(seen.length===1){m.delete(enumerate,k);m.set(enumerate,k);}}}
      if(discard)m.discard();else m.commit();return {seen,lists:names.map(n=>[[...m.keys(n)],m.size(n)])};}));
    assert.deepEqual(outs[0],outs[1],'logical seed '+SEED+' event '+e);
  }
  const cl=ix.residentCensus();ctx.diagnostic('logical census '+JSON.stringify(cl));
  assert.ok(cl.spillRuns>0&&cl.spilledPages>0&&cl.spilledReads>0,'runs spilled and spilled records read');
  rt.close();ol.close();g.close();gl.close();
});

function spilledRuntime(marker){
  const cap=spillFds(marker);
  try{
    const l=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true})),state=createOrdinaryReplayState(FORMAT2);
    withArena(SMALL,()=>installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true}));
    const rt=entityRuntime(state),ix=rt.index;l.latchSealEligibility();l.sealPoint('OPEN',()=>rt.workFiles());
    for(let r=0;r<40;r++){ix.begin();for(let n=0;n<10;n++)ix.set(marker+n,'member-'+r+'-'+'z'.repeat(40));ix.commit();}
    return {l,rt,ix,fds:cap.fds};
  }finally{cap.restore();}
}
const spilledName=(ix,marker)=>{for(const row of ix.order.rows())if(ix.isSpilled(row)){const [name]=ix.read(row);if(name.startsWith(marker))return name;}return undefined;};

test('TAMPER: a byte of a spilled page changed after warming refuses at the next use and at every use after it (LOGICAL_INDEX_CHECKSUM, SOURCE_INDEX_CHECKSUM); restored, the rows answer',()=>{
  const {l,rt,ix,fds}=spilledRuntime('tamper:ns:'),name=spilledName(ix,'tamper:ns:');
  assert.ok(name!==undefined&&fds.size>0,'precondition: spilled rows and their file');
  const warm=[...ix.keys(name)];assert.equal(warm.length,40,'warmed: the spilled rows read once');
  const spot=locate(fds,JSON.stringify([name,warm[0]]));assert.ok(spot,'the row in the spill file');
  flipAt(spot.fd,spot.at+3);
  const reads=ix.residentCensus().spilledReads;
  assert.equal(thrown(()=>[...ix.keys(name)])?.message,'LOGICAL_INDEX_CHECKSUM','the next use refuses');
  assert.equal(thrown(()=>ix.has(name,warm[0]))?.message,'LOGICAL_INDEX_CHECKSUM','and the next');
  assert.equal(thrown(()=>[...ix.keys(name)])?.message,'LOGICAL_INDEX_CHECKSUM','and the one after it (no warm answer)');
  assert.ok(ix.residentCensus().spilledReads>reads,'each use read the page from the file');
  flipAt(spot.fd,spot.at+3);
  assert.deepEqual([...ix.keys(name)],warm,'restored: the rows answer');
  rt.close();l.close();
  // source-intent rows, and the counter table over them (every name goes to the index)
  const cap=spillFds('tamper:key:');let x,t,sl;
  try{sl=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true}));[x]=withArena(SMALL,()=>[new SourceIntentIndex(temp(),sl,noop,noop,()=>sl.refuse())]);for(let i=0;i<300;i++)x.set('tamper:key:'+i,'value-'+i+'-'+'y'.repeat(40));}finally{cap.restore();}
  const key=[...Array(300).keys()].map(i=>'tamper:key:'+i).find(k=>x.isSpilled(x.lookup.find(Buffer.from(k),x.compare)));
  assert.ok(key!==undefined,'a spilled source-intent row');assert.match(x.get(key),/^value-/,'warmed');
  const s2=locate(cap.fds,key);flipAt(s2.fd,s2.at+1);
  assert.equal(thrown(()=>x.get(key))?.message,'SOURCE_INDEX_CHECKSUM');assert.equal(thrown(()=>x.get(key))?.message,'SOURCE_INDEX_CHECKSUM','again');
  flipAt(s2.fd,s2.at+1);assert.match(x.get(key),/^value-/,'restored');x.close();sl.close();
  const cap2=spillFds('count:');let cl;
  try{cl=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true}));t=withArena(SMALL,()=>new CounterTier(temp(),cl,{rows:0,units:4096}));for(let i=0;i<400;i++)t.set('count:'+i+':'+'c'.repeat(30),i+1);}finally{cap2.restore();}
  const name2=[...Array(400).keys()].map(i=>'count:'+i+':'+'c'.repeat(30)).find(n=>t.backing.isSpilled(t.backing.lookup.find(Buffer.from(n),t.backing.compare)));
  assert.ok(name2!==undefined,'a spilled count');const s3=locate(cap2.fds,name2);flipAt(s3.fd,s3.at+2);
  assert.equal(thrown(()=>t.get(name2))?.message,'SOURCE_INDEX_CHECKSUM','the counter table\'s cold read refuses');
  assert.equal(t.failure?.value?.message,'SOURCE_INDEX_CHECKSUM','and keeps it');
  t.close();cl.close();
});

test('SWAP: a spilled page copied over another (each internally valid) refuses at both; a truncated spill file refuses WORK_FILE_MISMATCH at the read',()=>{
  const {l,rt,ix,fds}=spilledRuntime('swap:ns:');
  const spilled=[...ix.order.rows()].filter(r=>ix.isSpilled(r)).map(r=>ix.read(r)[0]);
  const fd=[...fds][0],bytes=fileOf(fd);assert.ok(bytes.length>=2*PAGE,'two spilled pages');
  const inPage=(n,p)=>bytes.subarray(p*PAGE,(p+1)*PAGE).includes(Buffer.from(JSON.stringify(n)));
  const inFirst=[...new Set(spilled)].find(n=>inPage(n,0)),inSecond=[...new Set(spilled)].find(n=>inPage(n,1));
  fs.writeSync(fd,bytes.subarray(0,PAGE),0,PAGE,PAGE);
  assert.ok(inSecond!==undefined,'a namespace on the overwritten page');
  assert.equal(thrown(()=>[...ix.keys(inSecond)])?.message,'LOGICAL_INDEX_CHECKSUM','the overwritten page refuses (page id in the digest)');
  fs.writeSync(fd,bytes.subarray(PAGE,2*PAGE),0,PAGE,PAGE);
  assert.ok([...ix.keys(inSecond)].length>0,'restored');
  fs.ftruncateSync(fd,PAGE);
  assert.deepEqual(code(thrown(()=>[...ix.keys(inSecond)])),WF,'a short read is refused by the file, as on the physical path');
  fs.writeSync(fd,bytes,0,bytes.length,0);
  assert.ok(inFirst===undefined||[...ix.keys(inFirst)].length>0);
  rt.close();l.close();
});

test('SEAL: the spill file is registered and claimed; a spilled page changed and left changed is refused by the CLOSE sweep (NOT_SEALED, nothing published); changed and restored: SEALED',()=>{
  const clean=spilledRuntime('seal:clean:'),spill=[...clean.ix.workFiles()].filter(f=>f.sealState()?.mode==='APPEND'&&f.length>0&&f.length%PAGE===0&&![clean.ix.file].includes(f));
  assert.ok(spill.length===1&&clean.ix.residentCensus().spillFileBytes===spill[0].length,'the spill file is claimed by the index and in the seal registry (APPEND)');
  clean.l.sealPoint('CLOSE',()=>clean.rt.workFiles());clean.rt.close();clean.l.close();
  assert.deepEqual({...clean.l.sealOutcome()},{eligible:true,seal:'SEALED'});
  for(const restore of [false,true]){
    const o=spilledRuntime('seal:'+restore+':'),fd=[...o.fds][0];assert.ok(fd!==undefined);
    flipAt(fd,100);if(restore)flipAt(fd,100);
    const close=thrown(()=>o.l.sealPoint('CLOSE',()=>o.rt.workFiles()));thrown(()=>o.rt.close());thrown(()=>o.l.close());
    if(restore){assert.equal(close,undefined);assert.deepEqual({...o.l.sealOutcome()},{eligible:true,seal:'SEALED'},'restored before CLOSE: sealed');}
    else{assert.deepEqual(code(close),WF,'the CLOSE sweep refuses the changed spill file');assert.deepEqual({...o.l.sealOutcome()},{eligible:true,seal:'NOT_SEALED'},'not sealed: nothing is published');}
  }
});

test('COMPACT: a spill file whose pages die is compacted (checked copy, new generation) and stays bounded; a dead byte changed refuses WF at the RETIRE before the switch; a live page changed refuses at its copy',{ skip: WIN_SKIP_ORACLEWF }, ()=>{
  const build=(marker)=>{const cap=spillFds(marker);try{const l=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true}));const [x]=withArena(SMALL,()=>[new SourceIntentIndex(temp(),l,noop,noop,()=>l.refuse())]);
    const hl=new OwnerMemoryLedger(),h=new HeadSourceIntentIndex(temp(),hl,noop,noop,()=>hl.refuse());
    for(const m of [x,h])for(let i=0;i<300;i++)m.set(marker+i,'first-'+i+'-'+'f'.repeat(60));return {l,x,hl,h,fds:cap.fds};}finally{cap.restore();}};
  const o=build('compact:');
  let peak=0;
  for(let round=0;round<6;round++){for(const m of [o.x,o.h])for(let i=0;i<300;i++)m.set('compact:'+i,'round-'+round+'-'+i+'-'+'r'.repeat(60));const c=o.x.residentCensus();peak=Math.max(peak,c.spillFileBytes-(2*c.spilledPages*PAGE+65536));}
  const c=o.x.residentCensus();
  assert.ok(c.spillCompactions>0,'the spill file was compacted: '+JSON.stringify(c));
  assert.ok(peak<=PAGE*16,'the file stays within twice its live pages plus 64 KiB (and one run): '+peak);
  assert.deepEqual([...o.x.entries()],[...o.h.entries()],'answers equal the head class');
  o.x.close();o.h.close();o.l.close();o.hl.close();
  // a dead byte changed in the old file: the RETIRE before the switch refuses; a live spilled page changed: refused at its copy
  for(const target of ['dead','live']){
    const p=build('fault:'+target+':');
    const spilledKeys=()=>[...Array(300).keys()].map(i=>'fault:'+target+':'+i).filter(k=>p.x.isSpilled(p.x.lookup.find(Buffer.from(k),p.x.compare)));
    const before=spilledKeys();assert.ok(before.length>0,'spilled rows');
    const fd=[...p.fds][0],size=fs.fstatSync(fd).size;
    let error;
    if(target==='dead'){
      // rewrite the rows of the first spilled page so that page dies, then change a byte of it
      const first=fileOf(fd).subarray(0,PAGE);
      for(const k of before.filter(k=>first.includes(Buffer.from(k))))p.x.set(k,'moved');
      flipAt(fd,10);
      try{for(let r=0;r<40&&p.x.residentCensus().spillCompactions===0;r++)for(let i=0;i<300;i++)p.x.set('fault:dead:'+i,'again-'+r+'-'+'a'.repeat(60));}catch(e){error=e;}
      assert.deepEqual(code(error),WF,'the old file is verified whole before the switch: '+error+' '+JSON.stringify(p.x.residentCensus()));
      assert.equal(p.x.residentCensus().spillCompactions,0,'nothing switched');
    }else{
      const k=before[0],spot=locate(p.fds,k);flipAt(spot.fd,spot.at+1);
      try{for(let r=0;r<40&&p.x.residentCensus().spillCompactions===0;r++)for(let i=0;i<300;i++)if('fault:live:'+i!==k)p.x.set('fault:live:'+i,'again-'+r+'-'+'a'.repeat(60));}catch(e){error=e;}
      assert.equal(error?.message,'SOURCE_INDEX_CHECKSUM','a changed live page is refused at its copy');
      assert.equal(p.x.residentCensus().spillCompactions,0,'nothing switched');
    }
    thrown(()=>p.x.close());p.h.close();thrown(()=>p.l.close());p.hl.close();
    void size;
  }
});

// INDEX-COMPACT: the index's own compaction (row ids past twice its size plus 64, after deletes), not the spill file's: the
// old index's spill file is RETIREd with its packet and descriptor files before the switch, so a changed byte in a dead
// spilled page (never read again, not copied) refuses WORK_FILE_MISMATCH while the old index is still the published one
// (nothing switched, its rows and spill file unchanged). Contrast: a RETIRE without the resident tier's files switches
// first (one published compaction) and refuses only when the old spill file closes after the switch.
test('INDEX-COMPACT: a source-intent index compacts while its spill file has a dead page changed: WORK_FILE_MISMATCH at the RETIRE before the switch; nothing switched',()=>{
  const cap=spillFds('ixc:');let l,x;
  try{l=withArena(SMALL,()=>new OwnerMemoryLedger({stage3A:true}));[x]=withArena(SMALL,()=>[new SourceIntentIndex(temp(),l,noop,noop,()=>l.refuse())]);
    for(let i=0;i<300;i++)x.set('ixc:'+i,'v-'+i+'-'+'f'.repeat(60));}finally{cap.restore();}
  const keys=[...Array(300).keys()].map(i=>'ixc:'+i),row=k=>x.lookup.find(Buffer.from(k),x.compare);
  assert.equal(cap.fds.size,1,'one spill file');const fd=[...cap.fds][0],first=fileOf(fd).subarray(0,PAGE);
  // the rows of the first spilled page are deleted, so that page dies (and stays in the file: under 64 KiB dead, no spill compaction)
  const inFirst=keys.filter(k=>x.isSpilled(row(k))&&first.includes(Buffer.from(JSON.stringify(k).slice(1,-1)+'v-')));
  assert.ok(inFirst.length>0,'rows in the first spilled page');for(const k of inFirst)x.delete(k);
  const before=x.residentCensus();assert.ok(before.spilledPages>0&&before.spillCompactions===0,'a live spilled page remains; the spill file was not compacted: '+JSON.stringify(before));
  flipAt(fd,10);
  let error,deleted=0;
  try{for(const k of keys.filter(k=>!inFirst.includes(k))){x.delete(k);deleted++;if(x.workFileMetrics().compactionAttempts>0)break;}}catch(e){error=e;}
  const m=x.workFileMetrics(),after=x.residentCensus();
  assert.deepEqual({error:code(error),attempts:m.compactionAttempts,published:m.publishedCompactions},{error:WF,attempts:1,published:0},'refused at the RETIRE before the switch, after '+deleted+' deletes: '+JSON.stringify(m));
  assert.deepEqual({spillFileBytes:after.spillFileBytes,spillCompactions:after.spillCompactions,spilled:after.spilledPages>0},{spillFileBytes:before.spillFileBytes,spillCompactions:0,spilled:true},'the old resident tier and its spill file are still the index\'s: '+JSON.stringify(after));
  thrown(()=>x.close());thrown(()=>l.close());
});

test('BLIND-2 (D41, spilled tier): a second member is inserted while the first member\'s spilled page is changed: no spilled page is read; restored: both listed and SEALED; left changed: CHECKSUM at the first read and WORK_FILE_MISMATCH at CLOSE',()=>{
  const trace=restore=>{
    const o=spilledRuntime('blind:ns:'),name=spilledName(o.ix,'blind:ns:'),first=[...o.ix.keys(name)][0],spot=locate(o.fds,JSON.stringify([name,first]));
    assert.ok(spot,'the first member\'s spilled page');flipAt(spot.fd,spot.at+3);
    const reads=o.ix.residentCensus().spilledReads,insert=thrown(()=>{o.ix.begin();o.ix.set(name,'second-member');o.ix.commit();}),insertReads=o.ix.residentCensus().spilledReads-reads;
    if(restore)flipAt(spot.fd,spot.at+3);
    let listed,listError;try{listed=[...o.ix.keys(name)];}catch(e){listError=e.message;}
    const close=thrown(()=>o.l.sealPoint('CLOSE',()=>o.rt.workFiles()));thrown(()=>o.rt.close());thrown(()=>o.l.close());
    return {insert:insert?.message,insertReads,last:listed?.at(-1),count:listed?.length,listError,close:code(close),seal:o.l.sealOutcome().seal};
  };
  assert.deepEqual(trace(true),{insert:undefined,insertReads:0,last:'second-member',count:41,listError:undefined,close:undefined,seal:'SEALED'},'transient: ordered in memory, nothing read; restored before reload and seal');
  assert.deepEqual(trace(false),{insert:undefined,insertReads:0,last:undefined,count:undefined,listError:'LOGICAL_INDEX_CHECKSUM',close:WF,seal:'NOT_SEALED'},'persistent: refused at the first read and by the CLOSE sweep');
});
