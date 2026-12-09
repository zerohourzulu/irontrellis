// MEM-01 3B commit 4 (3B-R02, 3B-R03; B2-B4, A5-A7, Blind-3, F2): seal phases with fresh tokens, identity at both ends
// of every sweep, single-owner terminal finalization, publication only on SEALED, eligibility on the format-2 route only.
// Builder (Claude), 20 Nov 2026. 3B-IMPL-NOTE-01 §1 rows 3B-R02/R03; PSEUDOCODE-06 B1; TESTS-06 B1-B4, A5-A7; RULINGS-07
// Blind-3 ("physical identity (descriptor, length, ctime) at both ends of every seal sweep; ... growth-during-last-chunk
// test") and F2 ("ineligible ledgers close plainly with no seal error; tests on ordinary+anchors and invalid-at-k
// format-2+anchors"). WF = RecordStoreError READ_UNAVAILABLE / WORK_FILE_MISMATCH.
// Rows:
//  OWNER        a real format-2 held history with an anchor log on a stage-3A ledger: OPEN after the replay sweeps every
//               work file, CLOSE before the resources close; every file closes sealed or empty; the ledger closes
//               ELIGIBLE and SEALED. A plain (option-off) ledger: no registry, same facts.
//  DEAD         one byte of a work file changed between OPEN and CLOSE with no write by its owner: the CLOSE sweep refuses
//               WF; the ledger closes FAILED, NOT_SEALED. Contrast: skipping a file whose generation did not move.
//  NO-PERMIT    after OPEN a released file is swept again (its own RETIRE): OPEN is no close permission; a dead-byte
//               change made after OPEN refuses at that RETIRE (WF), the file still closes (unverified) and nothing seals.
//  BORROW       after a passed CLOSE, closing files runs no RETIRE (they borrow the CLOSE token) and they close sealed; a
//               file written after CLOSE closes unverified and the ledger does not seal (A5 healthy part).
//  SWAP         SourceIntentIndex compaction on stage-3A: a changed dead byte in the old packet file refuses WF at the
//               RETIRE before the switch: the index keeps its old files, the candidate is closed; a changed live packet
//               refuses SOURCE_INDEX_CHECKSUM at its copy; a clean compaction RETIREs the old files once and they close
//               sealed (A5 3B part, B4).
//  SHORT-READ   a sweep whose every read returns a short positive count still passes. Contrast: a short count read as EOF.
//  GROWTH       bytes appended to a file while its last chunk is read: WF after that chunk. Contrast: a length check only
//               before streaming.
//  EARLY        while a later file is swept, an earlier one is rewritten with its own bytes (content unchanged, ctime
//               moved): WF at the end of the phase. Contrast: a per-file check only.
//  A6           the seal decision is the last step of the first close: during the final audit and sample the outcome is
//               NOT_SEALED; AUDIT_FIRST at close leaves FAILED and NOT_SEALED; a repeated close changes nothing.
//  A7           compact, then grow the successor files again, then CLOSE: the successors are in the CLOSE sweep and the
//               ledger seals; registered = closed sealed + closed empty = accounting retirements.
//  F2-ORDINARY  an ordinary history with an anchor log: the ledger declines the seal, runs no phase, its anchor work file
//               closes plainly; INELIGIBLE, not eligible, and the publication gate does not refuse it.
//  F2-INVALID   a format-2 history refused at k with an anchor log: exact INVALID_HISTORY at k, nothing attached, no seal
//               phase, INELIGIBLE.
// Commit 4b: every seal point now takes the owner's claims (the files its components hold); the direct-ledger rows pass the
// files they made, so the cross-check (seal-3b-r02-claims.test.mjs) passes and the rows test what they tested before.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {recordHash} from '../src/hash.ts';
import {FORMAT1_TEST_TOOLING} from '../src/internal-format1.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {TRELLIS_FORMAT} from '../src/events.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
// MEM-01 3B commit 8 (resident tier): these rows change bytes of the packet files. A stage-3A owner's resident arena is set here below one page, so every row
// keeps the physical path (packet files, descriptor pages and their checks) as at the parent; the resident tier and its
// spill have their own rows (entity-runtime-3b-r08-resident*.test.mjs).
setLedgerSeamsForTests({...(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:{}),residentRowBytes:1});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'seal-3b-r02-'))));fs.chmodSync(d,0o700);return d;};
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
const stage3A=()=>new OwnerMemoryLedger({stage3A:true});
const pick=(o,keys)=>Object.fromEntries(keys.map(k=>[k,o[k]]));
const pause=ms=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
/** The unlinked work files this process holds open (descriptor, size), newest descriptor last. */
const workFds=()=>fs.readdirSync('/dev/fd').map(Number).filter(n=>{try{const s=fs.fstatSync(n);return s.isFile()&&s.nlink===0;}catch{return false;}}).map(fd=>({fd,size:fs.fstatSync(fd).size}));
const flip=(fd,at)=>{const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,at);b[0]^=1;fs.writeSync(fd,b,0,1,at);};
/** A file written through its own descriptor seam (the attacker's view), on the given ledger. */
function tracked3A(l,hooks={}){let fd;const f=new WorkFile({tempParent:temp(),memoryLedger:l,...hooks,wrote:d=>{fd=d;}});return {f,fd:()=>fd};}

// ---- real held histories (as ledger-3a-close.test.mjs) ----
let tick=1000;const now=()=>++tick;
async function heldHistory(ordinary){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,...(ordinary?{format:TRELLIS_FORMAT,[FORMAT1_TEST_TOOLING]:true,domain:{protocol:'irontrellis',version:'1',deploymentId:'own-case'}}:{domain:createLocalDomain()})};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key,...(ordinary?{readOnlyFormats:false,[FORMAT1_TEST_TOOLING]:true}:{})});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
function invalidAt(historyFile,k){
  const rows=fs.readFileSync(historyFile,'utf8').trim().split('\n').map(l=>JSON.parse(l));
  rows[k].event={...rows[k].event,data:{...rows[k].event.data,bogus:1}};let previous=rows[k-1].recordHash;
  for(let p=k;p<rows.length;p++){rows[p].previousHash=previous;rows[p].recordHash=recordHash(previous,rows[p].event,p);previous=rows[p].recordHash;}
  fs.writeFileSync(historyFile,rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
}
function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),...(ledger===undefined?{}:{memoryLedger:ledger})});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}
const facts=o=>JSON.parse(JSON.stringify({kind:o.kind,identity:o.identity(),capacity:o.capacity(),duties:o.dutySummary()}));
const settled=l=>{const c=l.sealCensus();return {registered:c.registered,active:c.active,closedSealed:c.closedSealed,closedEmpty:c.closedEmpty,closedUnverified:c.closedUnverified,poisoned:c.poisoned};};

// f21 (MR-191 item 4c): these tests find the unnamed work-file descriptors by listing /dev/fd, which Windows does not have;
// they run on Linux and macOS. The seal on a Windows work file is f21 test 13 (work-file-win32.test.mjs).
const needsDevFd={skip:process.platform==='win32'&&'lists /dev/fd to find the unnamed work-file descriptors; Windows has no /dev/fd (the Windows seal: f21 test 13)'};
test('OWNER: a format-2 held history seals: OPEN after the replay, CLOSE before the resources close, every file sealed or empty, SEALED',async()=>{
  const h=await heldHistory(false);
  const plain=openFacts(h),expected=facts(plain.o);plain.close();
  const l=stage3A(),f=openFacts(h,l);
  const open=l.sealCensus();
  // Releasing the planning snapshot sweeps its metadata file before the judgment snapshot reaches OPEN.
  assert.deepEqual({...open.phases},{OPEN:1,CLOSE:0,RETIRE:open.phases.RETIRE,QUERY:1});
  assert.ok(open.active>=10&&open.activeWritten>=3,'the OPEN sweep covered the owner\'s work files: '+JSON.stringify(open));
  assert.deepEqual(facts(f.o),expected,'facts unchanged');
  f.close();
  const after=l.sealCensus();assert.equal(after.phases.CLOSE,1);assert.equal(after.active,0,'every file closed with the facts');
  l.close();
  const c=settled(l);
  assert.equal(c.closedUnverified,0);assert.equal(c.poisoned,0);assert.equal(c.closedSealed+c.closedEmpty,c.registered);
  assert.equal(l.closeOutcome().disposition,'ELIGIBLE');assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'SEALED'});
});

test('DEAD: a byte changed between OPEN and CLOSE with no owner write refuses at the CLOSE sweep (WF); FAILED, NOT_SEALED',needsDevFd,async()=>{
  const h=await heldHistory(false),l=stage3A(),f=openFacts(h,l);
  const target=workFds().filter(x=>x.size>0).at(-1);assert.ok(target,'a written work file');
  flip(target.fd,target.size-1);
  const e=thrown(()=>f.close());
  assert.deepEqual(code(e),WF,'the CLOSE sweep refuses: '+e);
  assert.equal(l.sealCensus().phases.CLOSE,0,'the CLOSE phase did not pass');
  l.close();
  assert.equal(l.closeOutcome().disposition,'FAILED');assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'NOT_SEALED'});
});

test('NO-PERMIT: OPEN is no close permission: a file released after OPEN is swept again; a change after OPEN refuses at its RETIRE',()=>{
  const l=stage3A();l.latchSealEligibility();
  const a=tracked3A(l),b=tracked3A(l);a.f.append(Buffer.alloc(5000,7));b.f.append(Buffer.alloc(300,9));
  l.sealPoint('OPEN',()=>[a.f,b.f]);
  assert.equal(l.sealCensus().phases.OPEN,1);
  b.f.close();
  assert.deepEqual({...l.sealCensus().phases},{OPEN:1,CLOSE:0,RETIRE:1,QUERY:0},'the release ran its own RETIRE');
  flip(a.fd(),10);
  assert.deepEqual(code(thrown(()=>a.f.close())),WF,'the RETIRE at release refuses the changed byte');
  assert.equal(a.f.length,5000);assert.throws(()=>a.f.read(0,1),e=>e.detail?.reason==='FACTS_CLOSED','the file was still closed');
  l.close();
  assert.deepEqual(pick(settled(l),['closedSealed','closedUnverified']),{closedSealed:1,closedUnverified:1});
  assert.equal(l.closeOutcome().disposition,'FAILED');assert.equal(l.sealOutcome().seal,'NOT_SEALED');
});

test('BORROW: after a passed CLOSE files close sealed with no RETIRE; a write after CLOSE closes unverified and nothing seals',()=>{
  const l=stage3A();l.latchSealEligibility();
  const a=tracked3A(l),b=tracked3A(l),c=tracked3A(l),lazy=tracked3A(l);a.f.append(Buffer.alloc(70000,1));b.f.append(Buffer.alloc(10,2));c.f.append(Buffer.alloc(10,3));
  l.sealPoint('CLOSE',()=>[a.f,b.f,c.f,lazy.f]);
  a.f.close();b.f.close();lazy.f.close();
  assert.deepEqual({...l.sealCensus().phases},{OPEN:0,CLOSE:1,RETIRE:0,QUERY:0},'no RETIRE: the files borrow the CLOSE token');
  assert.deepEqual(pick(settled(l),['closedSealed','closedEmpty','closedUnverified']),{closedSealed:2,closedEmpty:1,closedUnverified:0});
  const sealedTwin=stage3A();sealedTwin.latchSealEligibility();const t=tracked3A(sealedTwin);t.f.append(Buffer.alloc(3,1));sealedTwin.sealPoint('CLOSE',()=>[t.f]);t.f.close();sealedTwin.close();
  assert.deepEqual({...sealedTwin.sealOutcome()},{eligible:true,seal:'SEALED'},'the healthy twin seals');
  c.f.append(Buffer.alloc(1,4));c.f.close();
  assert.equal(l.sealCensus().phases.RETIRE,0,'no phase starts inside CLOSE');
  l.close();
  assert.equal(settled(l).closedUnverified,1);
  assert.equal(l.closeOutcome().disposition,'ELIGIBLE','no owner failure');assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'NOT_SEALED'},'an unverified file: not SEALED');
});

function indexWithDeadBytes(l){
  const index=new SourceIntentIndex(temp(),l,()=>{},()=>{},()=>{});
  for(let i=0;i<20;i++)index.set('key'+i,'value'+i);
  for(let i=0;i<10;i++)index.delete('key'+i);
  const packets=workFds().find(x=>{if(x.size!==index.file.length)return false;const b=Buffer.alloc(2);fs.readSync(x.fd,b,0,2,0);return b.toString()==='["';});
  assert.ok(packets,'the packet file');return {index,packets};
}
/** 100 packets, 70 deleted (dead bytes at the front, live ones at the end); compaction starts when deleteUntilCompaction
 * takes the live count to 17 (rows 100 > 2 x 17 + 64), and copies the 17 live packets into a candidate. */
function indexBeforeCompaction(l){
  const index=new SourceIntentIndex(temp(),l,()=>{},()=>{},()=>{});
  for(let i=0;i<100;i++)index.set('key'+i,'value'+i);
  for(let i=0;i<70;i++)index.delete('key'+i);
  const packets=workFds().find(x=>{if(x.size!==index.file.length)return false;const b=Buffer.alloc(2);fs.readSync(x.fd,b,0,2,0);return b.toString()==='["';});
  assert.ok(packets,'the packet file');
  const deleteUntilCompaction=()=>{for(let i=70;i<83;i++)index.delete('key'+i);};
  return {index,packets,deleteUntilCompaction};
}
for(const variant of ['copying compaction','clear'])
test('SWAP, '+variant+': a changed dead byte in the old packet file refuses at the RETIRE before the switch (WF); the old files stay; the candidate closes once',needsDevFd,()=>{
  const l=stage3A();l.latchSealEligibility();const {index,packets,deleteUntilCompaction}=indexBeforeCompaction(l);
  const oldFile=index.file,oldRows=index.rows.file,registered=l.sealCensus().registered;
  flip(packets.fd,2);// inside key0's packet, deleted: a dead byte
  const e=thrown(variant==='clear'?()=>index.clear():deleteUntilCompaction);
  assert.deepEqual(code(e),WF);
  assert.equal(index.file,oldFile,'no switch: the index keeps its old packet file');assert.equal(index.rows.file,oldRows);
  const c=l.sealCensus();
  assert.equal(c.registered,registered+2,'a candidate packet file and descriptor file were made');
  assert.equal(c.phases.RETIRE,0);assert.equal(c.active,2,'the old files only: the candidate closed');
  assert.deepEqual(variant==='clear'?{closedEmpty:c.closedEmpty}:{closedUnverified:c.closedUnverified},variant==='clear'?{closedEmpty:2}:{closedUnverified:2},'the candidate closed once (empty after a clear; unverified after copying: the owner failed)');
  index.close();l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('SWAP: a changed live packet refuses at its copy (SOURCE_INDEX_CHECKSUM), before any RETIRE',needsDevFd,()=>{
  const l=stage3A();l.latchSealEligibility();const {index,packets,deleteUntilCompaction}=indexBeforeCompaction(l);
  flip(packets.fd,packets.size-3);// the last packet (key99) is live
  const oldFile=index.file;
  const e=thrown(deleteUntilCompaction);
  assert.equal(e?.message,'SOURCE_INDEX_CHECKSUM');
  assert.equal(index.file,oldFile,'no switch');
  const c=l.sealCensus();assert.equal(c.active,2,'the old files are still active, never retired');
  assert.equal(c.phases.RETIRE,2,'only the candidate\'s two files were swept, at their own disposal (this test\'s owner callback does not poison)');
  try{index.close();}catch{/* the owner failed */}l.close();
});
test('SWAP: a clean compaction RETIREs the old files once, switches, and they close sealed; the ledger seals',needsDevFd,()=>{
  const l=stage3A();l.latchSealEligibility();const {index}=indexWithDeadBytes(l);
  const oldFile=index.file;index.clear();
  assert.notEqual(index.file,oldFile,'switched');
  const c=l.sealCensus();assert.equal(c.phases.RETIRE,1,'one RETIRE for both old files');assert.equal(c.closedSealed,2);
  index.set('after','1');l.sealPoint('CLOSE',()=>index.workFiles());index.close();l.close();
  assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'SEALED'});
});

test('SHORT-READ: every sweep read returning a short positive count still passes (APPEND and PAGED)',()=>{
  const l=stage3A();l.latchSealEligibility();
  const short={fault:(op)=>op==='seal'?{maximumBytes:999}:undefined};
  const a=new WorkFile({tempParent:temp(),memoryLedger:l,...short});a.append(Buffer.alloc(150000,5));
  const anchors=[];const {createHash}=globalThis.process.getBuiltinModule('node:crypto');
  const p=new WorkFile({tempParent:temp(),memoryLedger:l,...short,paged:{pageBytes:4096,anchor:i=>anchors[i]}});
  for(let i=0;i<3;i++){const page=Buffer.alloc(4096,i+1);p.append(page);anchors[i]=createHash('sha256').update(page).digest();}
  l.sealPoint('OPEN',()=>[a,p]);
  assert.equal(l.sealCensus().phases.OPEN,1);
  a.close();p.close();l.close();assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'NOT_SEALED'},'OPEN alone never seals');
});

test('GROWTH: bytes appended while the last chunk is read refuse after that chunk (WF)',()=>{
  const l=stage3A();l.latchSealEligibility();let fd,grew=0;
  const a=new WorkFile({tempParent:temp(),memoryLedger:l,wrote:d=>{fd=d;},fault:(op,ctx)=>{if(op==='seal'&&ctx.offset+ctx.length===200000&&grew===0){grew++;fs.writeSync(fd,Buffer.alloc(10,1),0,10,200000);}}});
  a.append(Buffer.alloc(200000,3));
  assert.deepEqual(code(thrown(()=>l.sealPoint('OPEN',()=>[a]))),WF);
  assert.equal(grew,1,'the growth happened during the last chunk');
  a.close();l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});

test('EARLY: an earlier file rewritten with its own bytes while a later one is swept refuses at the end of the phase (WF)',needsDevFd,()=>{
  const l=stage3A();l.latchSealEligibility();let fdA,touched=0;
  const a=new WorkFile({tempParent:temp(),memoryLedger:l,wrote:d=>{fdA=d;}});a.append(Buffer.from('early file bytes'));
  const b=new WorkFile({tempParent:temp(),memoryLedger:l,fault:(op)=>{if(op==='seal'&&touched===0){touched++;pause(5);const x=Buffer.alloc(1);fs.readSync(fdA,x,0,1,0);fs.writeSync(fdA,x,0,1,0);}}});
  b.append(Buffer.alloc(1000,2));
  const e=thrown(()=>l.sealPoint('OPEN',()=>[a,b]));
  assert.equal(touched,1);assert.equal(fs.readFileSync('/dev/fd/'+fdA,'utf8'),'early file bytes','content unchanged: only the identity moved');
  assert.deepEqual(code(e),WF);
  a.close();b.close();l.close();
});

test('A6: the seal decision is the last step of the first close; AUDIT_FIRST leaves FAILED and NOT_SEALED; a repeated close changes nothing',()=>{
  class Spy extends OwnerMemoryLedger{faults={};seen=[];audit(){this.seen.push(['audit',this.sealOutcome().seal]);if(this.faults.audit)throw this.faults.audit;return super.audit();}sample(){if(this.watch)this.seen.push(['sample',this.sealOutcome().seal]);return super.sample();}}
  for(const fault of [undefined,Error('AUDIT_FIRST')]){
    const l=new Spy({stage3A:true});l.latchSealEligibility();const a=tracked3A(l);a.f.append(Buffer.alloc(9,1));l.sealPoint('CLOSE',()=>[a.f]);a.f.close();
    l.seen=[];l.faults={audit:fault};l.watch=true;
    const e=thrown(()=>l.close());l.watch=false;
    assert.equal(e,fault);
    assert.ok(l.seen.length>=2&&l.seen.every(([,s])=>s==='NOT_SEALED'),'no momentary SEALED: '+JSON.stringify(l.seen));
    assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:fault===undefined?'SEALED':'NOT_SEALED'});
    assert.equal(l.closeOutcome().disposition,fault===undefined?'ELIGIBLE':'FAILED');
    l.seen=[];l.watch=true;assert.equal(thrown(()=>l.close()),fault);l.watch=false;assert.deepEqual(l.seen,[],'a repeated close does no work');
    assert.equal(l.sealOutcome().seal,fault===undefined?'SEALED':'NOT_SEALED');
  }
});

test('A7: compact, grow the successors, then CLOSE: the successors are swept and close sealed; the counts reconcile',needsDevFd,()=>{
  const l=stage3A();l.latchSealEligibility();const {index}=indexWithDeadBytes(l);
  index.clear();for(let i=0;i<30;i++)index.set('again'+i,'v'+i);
  l.sealPoint('CLOSE',()=>index.workFiles());const swept=l.sealCensus().sweptFiles;
  index.close();l.close();
  const c=l.sealCensus(),inputs={registered:c.registered};
  assert.equal(c.phases.RETIRE,1);assert.ok(swept>=4,'RETIRE (2 old files) and CLOSE (the 2 successors)');
  assert.equal(c.closedSealed+c.closedEmpty,inputs.registered);assert.equal(c.closedUnverified,0);
  assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'SEALED'});
});

test('F2-ORDINARY: an ordinary history with an anchor log: seal declined, no phase, the anchor work file closes plainly; INELIGIBLE',async()=>{
  const h=await heldHistory(true),l=stage3A(),f=openFacts(h,l);
  assert.equal(f.o.kind,'ORDINARY');
  f.close();l.close();
  const c=l.sealCensus();
  assert.deepEqual({declined:c.declined,phases:{...c.phases},sweptFiles:c.sweptFiles},{declined:true,phases:{OPEN:0,CLOSE:0,RETIRE:0,QUERY:0},sweptFiles:0});
  assert.equal(c.registered,1,'the anchor work file, made before the format was known');
  assert.equal(l.closeOutcome().disposition,'INELIGIBLE');assert.deepEqual({...l.sealOutcome()},{eligible:false,seal:'NOT_SEALED'});
});

test('F2-INVALID: a format-2 history refused at k with an anchor log: exact INVALID_HISTORY at k, nothing attached, no seal phase; INELIGIBLE',async()=>{
  const h=await heldHistory(false),k=3;invalidAt(h,k);
  const l=stage3A();
  const e=thrown(()=>openFacts(h,l));
  assert.deepEqual({code:e?.code,position:e?.detail?.position,message:e?.message,attached:Object.hasOwn(e??{},'cleanupErrors')},{code:'INVALID_HISTORY',position:k,message:'history rejected at position 3: EVENT_DATA_INVALID ($.data.bogus: is not a declared field)',attached:false});
  assert.deepEqual({...l.sealCensus().phases},{OPEN:0,CLOSE:0,RETIRE:l.sealCensus().phases.RETIRE,QUERY:0});
  l.close();
  assert.equal(l.closeOutcome().disposition,'INELIGIBLE');assert.deepEqual(l.closeOutcome().errors,[]);assert.equal(l.sealOutcome().eligible,false);
});
