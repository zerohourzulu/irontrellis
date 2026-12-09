// MEM-01 3B commit 3 (3B-R01, B1; IMP-1): the seal registry and sealed writes. Builder (Claude), 20 Nov 2026.
// 3B-IMPL-NOTE-01 §1 row 3B-R01: "Seal registry: every private work file registered at construction (unopened, lazy,
// candidate, query, metadata, anchor, pre-3C spool); APPEND hashes the bytes actually written; PAGED takes aligned full
// pages; a partial write poisons." TESTS-06 B1 (File modes and registration): "Force short positive writes then complete.
// Separately request APPEND overwrite, unaligned page write, and EIO after a partial write. Legal short loop OK, digest
// covers exactly returned bytes. Mode/alignment violation WF, F. Partial EIO gives IO, F, poisoned and no advanced page
// anchor. Never-opened closes empty." Contrast: hashing requested bytes; accepting arbitrary overwrite.
// WF = RecordStoreError READ_UNAVAILABLE / WORK_FILE_MISMATCH; IO = READ_UNAVAILABLE / WORK_FILE_IO with token EIO.
// Rows:
//  SHORT     stage-3A, APPEND: every write capped at 3 bytes (positive short counts); the loop completes and the entry's
//            digest is the SHA-256 of the bytes on disk; nothing poisoned.
//  PARTIAL   stage-3A, APPEND: 4 bytes written, then EIO: IO; the digest covers exactly the 4 written bytes; the entry and
//            the ledger are poisoned; the entry takes no further write (WF); a latched ledger closes FAILED.
//  MODE      an APPEND file refuses overwrite (WF) on every ledger kind; on stage-3A the entry and ledger are poisoned.
//  ALIGN     a PAGED file refuses a partial-page append, an append at an unaligned end and a partial-page overwrite (WF).
//  PAGED     PagedLogicalRows on stage-3A: an overwrite that writes 100 bytes then fails EIO: IO, poisoned; with the
//            page's old bytes put back the row reads its old value, so the resident page anchor did not advance.
//  EMPTY     a file never written closes empty; a written one (no seal phase yet) closes unverified.
//  REGISTRY  every work file the owners create on a stage-3A ledger has a seal entry: index files, paged rows, the
//            gateway metadata file, a lazy record store file and an unopened memo file; the registry's count equals
//            the ledger's accounting registrations. Option-off and no ledger: no entry, no digest.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {PagedLogicalRows} from '../src/paged-logical-rows.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {InspectMetadataWork} from '../src/inspect-metadata-work.ts';
import {KnownRootMemo} from '../src/known-root-memo.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
// MEM-01 3B commit 8 (resident tier): these rows pin which work files the owners write. A stage-3A owner's resident arena is set here below one page, so every row
// keeps the physical path (packet files, descriptor pages and their checks) as at the parent; the resident tier and its
// spill have their own rows (entity-runtime-3b-r08-resident*.test.mjs).
setLedgerSeamsForTests({...(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:{}),residentRowBytes:1});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'seal-3b-r01-'))));fs.chmodSync(d,0o700);return d;};
const sha=b=>createHash('sha256').update(b).digest('hex');
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const IO=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_IO',token:'EIO'}];
const eio=()=>Object.assign(new Error('injected EIO'),{code:'EIO'});
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
function fileOf(make,hooks={}){let fd;const l=make();const f=new WorkFile({tempParent:temp(),memoryLedger:l,...hooks,wrote:(d)=>{fd=d;hooks.wrote?.(d);}});return {f,l,fd:()=>fd};}
const onDisk=fd=>{const n=fs.fstatSync(fd).size,b=Buffer.alloc(n);if(n)fs.readSync(fd,b,0,n,0);return b;};
const LEDGERS={'stage-3A':()=>new OwnerMemoryLedger({stage3A:true}),'option-off':()=>new OwnerMemoryLedger(),'no ledger':()=>undefined};

// f21 (MR-191 item 4c): these tests find the unnamed work-file descriptors by listing /dev/fd, which Windows does not have;
// they run on Linux and macOS. The seal on a Windows work file is f21 test 13 (work-file-win32.test.mjs).
const needsDevFd={skip:process.platform==='win32'&&'lists /dev/fd to find the unnamed work-file descriptors; Windows has no /dev/fd (the Windows seal: f21 test 13)'};
test('B1 SHORT: positive short writes complete; the digest is the SHA-256 of exactly the bytes written',()=>{
  const c=fileOf(LEDGERS['stage-3A'],{fault:(op,ctx)=>op==='write'?{maximumBytes:3}:undefined});
  const parts=[Buffer.from('0123456789'),Buffer.from('abcdefghijklmnopq'),Buffer.from('Z')];
  for(const p of parts)c.f.append(p);
  const disk=onDisk(c.fd());
  assert.deepEqual(disk,Buffer.concat(parts));
  assert.deepEqual({...c.f.sealState()},{mode:'APPEND',length:28,digest:sha(disk)});
  const census=c.l.sealCensus();
  assert.deepEqual({registered:census.registered,active:census.active,activeWritten:census.activeWritten,poisoned:census.poisoned},{registered:1,active:1,activeWritten:1,poisoned:0});
  c.f.close();c.l.close();
});

test('B1 PARTIAL: EIO after a partial write is IO; the digest covers exactly the written bytes; entry and ledger poisoned; a latched ledger closes FAILED',()=>{
  let calls=0;
  const c=fileOf(LEDGERS['stage-3A'],{fault:(op)=>{if(op!=='write'||calls>=2)return undefined;calls++;if(calls===1)return {maximumBytes:4};throw eio();}});
  c.l.latchSealEligibility();
  const e=thrown(()=>c.f.append(Buffer.from('0123456789')));
  assert.deepEqual(code(e),IO);
  assert.deepEqual(onDisk(c.fd()),Buffer.from('0123'),'4 bytes reached the file');
  assert.deepEqual({...c.f.sealState()},{mode:'APPEND',length:4,digest:sha(Buffer.from('0123'))},'the digest covers the bytes actually written, not the request');
  const census=c.l.sealCensus();
  assert.deepEqual({poisoned:census.poisoned,activePoisoned:census.activePoisoned},{poisoned:1,activePoisoned:1});
  assert.deepEqual(code(thrown(()=>c.f.append(Buffer.from('more')))),WF,'a poisoned entry takes no further write');
  c.f.close();c.l.close();
  assert.equal(c.l.closeOutcome().disposition,'FAILED');
  assert.deepEqual({closedUnverified:c.l.sealCensus().closedUnverified,closedEmpty:c.l.sealCensus().closedEmpty},{closedUnverified:1,closedEmpty:0});
});

for(const [name,make] of Object.entries(LEDGERS))
test('B1 MODE, '+name+': an APPEND file refuses an overwrite (WF) and writes nothing',()=>{
  const c=fileOf(make);c.f.append(Buffer.from('abcdefgh'));c.l?.latchSealEligibility();
  assert.deepEqual(code(thrown(()=>c.f.overwrite(0,Buffer.from('XY')))),WF);
  assert.deepEqual(onDisk(c.fd()),Buffer.from('abcdefgh'),'nothing was overwritten');
  if(name==='stage-3A')assert.equal(c.l.sealCensus().poisoned,1,'the entry is poisoned');
  c.f.close();if(c.l){c.l.close();if(name==='stage-3A')assert.equal(c.l.closeOutcome().disposition,'FAILED');}
});

for(const [name,make] of Object.entries(LEDGERS))
test('B1 ALIGN, '+name+': a PAGED file takes only aligned full pages (WF otherwise)',()=>{
  const anchors=[];const l=make();const f=new WorkFile({tempParent:temp(),memoryLedger:l,paged:{pageBytes:64,anchor:p=>anchors[p]}});
  assert.deepEqual(code(thrown(()=>f.append(Buffer.alloc(10,1)))),WF,'partial page append');
  const g=new WorkFile({tempParent:temp(),memoryLedger:l,paged:{pageBytes:64,anchor:p=>anchors[p]}});
  assert.equal(g.append(Buffer.alloc(64,1)),0);assert.equal(g.append(Buffer.alloc(64,2)),64);
  assert.deepEqual(code(thrown(()=>g.overwrite(0,Buffer.alloc(32,3)))),WF,'partial page overwrite');
  assert.deepEqual(code(thrown(()=>g.overwrite(32,Buffer.alloc(64,3)))),WF,'unaligned overwrite');
  const h=new WorkFile({tempParent:temp(),memoryLedger:l,paged:{pageBytes:64,anchor:p=>anchors[p]}});
  h.append(Buffer.alloc(64,1));h.append(Buffer.alloc(64,2));h.overwrite(64,Buffer.alloc(64,4));
  assert.equal(h.length,128,'a whole aligned page inside the extent is accepted');
  if(name==='stage-3A')assert.equal(l.sealCensus().poisoned,2,'the two refusing files are poisoned; the third is not');
  f.close();g.close();h.close();l?.close();
});

test('B1 PAGED: a page overwrite that fails after a partial write is IO and poisoned; the resident page anchor did not advance',needsDevFd,()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),rows=new PagedLogicalRows(temp(),l);
  const v=i=>({offset:i*10,bytes:5,sha256:sha(String(i)),sequence:i});
  for(let i=0;i<3;i++)rows.set(i,v(i));
  const require=createRequire(import.meta.url),cjs=require('node:fs'),real=cjs.writeSync;let phase=0,target;
  // the next write to the page file writes 100 bytes, and the one after it fails EIO
  cjs.writeSync=function(fd,buf,off,len,pos){if(phase===1&&fd===target){phase=2;return real.call(this,fd,buf,off,Math.min(len,100),pos);}if(phase===2&&fd===target){phase=3;throw eio();}return real.apply(this,arguments);};
  syncBuiltinESMExports();
  let before;
  try{
    // the page file's descriptor: the only file this ledger's rows wrote
    const fds=fs.readdirSync('/dev/fd').map(Number).filter(n=>{try{const s=fs.fstatSync(n);return s.isFile()&&s.nlink===0&&s.size===4096;}catch{return false;}});
    assert.ok(fds.length>=1);target=fds[fds.length-1];before=Buffer.alloc(4096);fs.readSync(target,before,0,4096,0);
    phase=1;
    const e=thrown(()=>rows.set(1,v(9)));
    assert.deepEqual(code(e),IO);
  }finally{cjs.writeSync=real;syncBuiltinESMExports();}
  assert.equal(phase,3,'the partial write and the failure both happened');
  assert.equal(l.sealCensus().poisoned,1);
  fs.writeSync(target,before,0,4096,0);
  assert.deepEqual(rows.get(1),v(1),'with the old page bytes back the old anchor still authenticates the page');
  rows.close();l.close();
});

test('B1 EMPTY: a file never written closes empty; a written file released by a healthy owner runs its own RETIRE and closes sealed',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),a=new WorkFile({tempParent:temp(),memoryLedger:l}),b=new WorkFile({tempParent:temp(),memoryLedger:l});
  b.append(Buffer.from('x'));
  assert.deepEqual({...a.sealState()},{mode:'APPEND',length:0,digest:sha(Buffer.alloc(0))});
  a.close();b.close();
  const c=l.sealCensus();assert.deepEqual({registered:c.registered,active:c.active,closedEmpty:c.closedEmpty,closedSealed:c.closedSealed,closedUnverified:c.closedUnverified,retire:c.phases.RETIRE},{registered:2,active:0,closedEmpty:1,closedSealed:1,closedUnverified:0,retire:1});
  l.close();
});

test('B1 REGISTRY: every work file the owners create on a stage-3A ledger has a seal entry, opened or not; none elsewhere',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),parent=temp();
  const index=new SourceIntentIndex(parent,l,()=>{},()=>{},()=>{});
  index.set('a','1');index.set('b','2');
  const meta=new InspectMetadataWork(parent,{},l);meta.table('t').set('k','v');
  const memo=new KnownRootMemo(parent,l);
  const rows=new PagedLogicalRows(parent,l);
  const census=l.sealCensus(),inputs=l.workFileInputs();
  assert.equal(census.registered,inputs.registeredFiles,'one seal entry per accounting registration');
  assert.equal(census.registered,5,'index packets + index rows, metadata, memo file, paged rows');
  assert.equal(census.activeWritten,3,'index packets, index rows (PAGED) and metadata were written; memo and rows are unopened');
  assert.deepEqual([index.file.sealState().mode,index.rows.file.sealState().mode,rows.file.sealState().mode],['APPEND','PAGED','PAGED']);
  index.close();meta.close();memo.close();rows.close();
  const after=l.sealCensus();assert.deepEqual({active:after.active,closedEmpty:after.closedEmpty,closedSealed:after.closedSealed,closedUnverified:after.closedUnverified},{active:0,closedEmpty:2,closedSealed:3,closedUnverified:0},'each written file ran its own RETIRE at release (3B commit 4)');
  l.close();
  for(const make of [LEDGERS['option-off'],LEDGERS['no ledger']]){
    const m=make(),f=new WorkFile({tempParent:temp(),memoryLedger:m});f.append(Buffer.from('x'));
    assert.equal(f.sealState(),undefined,'no seal entry, no digest');
    if(m)assert.deepEqual({...m.sealCensus()},{tracked:false});
    f.close();m?.close();
  }
});
