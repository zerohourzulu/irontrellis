// f17 (MEM52 M29; Coordinator rulings MR-106 and MR-123). Builder (Claude), 28 Nov 2026. After one full sweep, a
// verified root of a record store authenticates only the rows written since the last verified root (each checked against
// its index neighbours' authenticated keys) and refolds only from the first changed leaf, with a fold cache in table
// memory; a full sweep when an fstat of the live work file differs from the one after the store's own last write, after a
// compaction, when the dirty table fills, after a failed root, and as the final root of a pass (requireFullSweep). Rows:
//  EIO        (MR-123 (a)) EIO on reads of rows written since the last root refuses WORK_FILE_IO / EIO at the next root,
//             and the first faulted read is of such a row; EIO on an extent with no write is not read by an incremental
//             root and refuses at the final full sweep.
//  EXTERNAL   (MR-123 (b), T2) a live row's bytes changed through a second write to the work file between roots: the next
//             root refuses WORK_FILE_MISMATCH, with and without a size change, and in the same second as the store's last
//             write (the fstat signal compares ctime in ns, mtime, size, inode and device). Contrast: a copy of this class
//             with the signal removed returns a root over the changed row (its final full sweep still refuses).
//  EXTERNAL, THEN OWN WRITE (F17-1, MR-130; Fable r34 G1) a byte changed by another writer, then one or more own writes
//             to the same file before the root: the next root refuses WORK_FILE_MISMATCH (each own write first compares the
//             file with the stamp its last write left). Contrast: a copy without that compare returns the root.
//  OWN WRITE  (T3) a row the store rewrote after a root is authenticated at the next root (slab and disk rows); a body
//             changed in its slab after the rewrite refuses there, with no fstat signal involved.
//  ORDER      (T4) the stale-key tripwire across roots refuses at the next incremental root; an index whose entries were
//             swapped with no store write (a test copy of the index) refuses at the first root after a delete makes the
//             swapped rows adjacent to a marked row, and at the final full sweep in any case.
//  COUNTERS   per root, authenticated rows <= the rows written since (plus one full sweep), event leaves <= new events +
//             64, hashes <= suffix + 64 + 2 log2 leaves; every root equal to the unverified fold and to the parent class.
//  MODEL      seeded random programs (IRONTRELLIS_TEST_F17_SEED) with events, rows before and after the event block,
//             replacements, deletes, slab-to-disk moves and compactions: every verified root equal to the parent class's
//             full sweep and to this class's unverified fold.
//  SAMPLES    sampling at frontier high-water marks keeps every ledger peak of per-leaf sampling, also when an event
//             provider changes counted memory mid-fold (the backingEpoch() trigger; contrast: without it the peak is missed).
//  MEMORY     the dirty table and the fold cache are table memory the ledger counts, made only after a verified root.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {CompactRecordStore as ParentRecordStore} from './support/r07-parent/compact-record-store.ts';
import {recordKey} from '../src/state-records.ts';
import {BackingVersion} from '../src/backing-version.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
if(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1')setLedgerSeamsForTests({denseAudit:true});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'record-store-f17-'))));fs.chmodSync(d,0o700);return d;};
const WF='WORK_FILE_MISMATCH';
const reason=fn=>{try{fn();}catch(e){return e.detail?.reason??e.code??String(e.message);}return 'OK';};
const S=i=>'agent:shared-prefix-long-enough-'+String(i).padStart(5,'0');
const body=(i,pad=0)=>({id:'row:'+i,n:i,pad:'p'.repeat(pad)});
const stamp=fd=>{const s=fs.fstatSync(fd,{bigint:true});return {size:s.size,ctimeNs:s.ctimeNs,mtimeNs:s.mtimeNs};};
const sleep=ms=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
/** MR-236: a write's fstat stamp is taken from the file system's clock, which on Linux before 6.13 moves in kernel ticks
 * (1 to 10 ms), not in nanoseconds. A same-size write in the same tick as the store's last write leaves size, ctime and
 * mtime as they were, so no fstat signal can see it (the final full sweep still refuses it). afterTick(ref) returns once
 * a probe file written now gets a later ctime and mtime than ref: a write made after it returns has a stamp of its own.
 * tickStart() returns just after the clock ticked, to place the writes that follow at the start of a tick. */
const tickDir=temp();
const probeStamp=()=>{const fd=fs.openSync(path.join(tickDir,'tick'),'w',0o600);try{fs.writeSync(fd,'t');return stamp(fd);}finally{fs.closeSync(fd);}};
function afterTick(ref){for(let i=0;i<10000;i++){const p=probeStamp();if(p.ctimeNs>ref.ctimeNs&&p.mtimeNs>ref.mtimeNs)return;sleep(1);}assert.fail('the file system clock did not pass '+ref.ctimeNs);}
function tickStart(){const first=probeStamp().ctimeNs;for(let i=0;i<1000000;i++)if(probeStamp().ctimeNs!==first)return;assert.fail('no clock tick seen');}
/** An append-only event leaf provider (the leaves only: roots read nothing else). */
function eventLog(){const leaves=[];return {leaves,add(){leaves.push(createHash('sha256').update('event '+leaves.length).digest());},provider:{count:()=>leaves.length,leaf:p=>leaves[p],record:p=>({p})}};}
/** A record store as the entity runtime makes it on a stage-3A ledger, with its writes recorded and a fault hook. */
function open(Store=CompactRecordStore,options={}){
  const l=Store===ParentRecordStore?undefined:new OwnerMemoryLedger({stage3A:true});
  const writes=[],hook={fault:undefined};
  const s=new Store({...(l?{memoryLedger:l}:{}),tempParent:temp(),bodyBudgetBytes:0,...options,wrote:(fd,offset,n)=>{writes.push([fd,offset,n]);},fault:(op,at)=>hook.fault?.(op,at)});
  if(l){l.registerCounted('storeBodies',()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion,'bodiesInMemory');l.registerCounted('storeTables',()=>s.privateTableBuffers(),()=>s.tableBackingVersion,'tables');}
  /** key's payload ([u32 key bytes][key][body]): its last copy in the newest work file holding one. */
  const locate=key=>{
    const k=Buffer.from(key,'utf8'),pattern=Buffer.alloc(4+k.length);pattern.writeUInt32LE(k.length,0);k.copy(pattern,4);
    for(const fd of [...new Set(writes.map(w=>w[0]))].reverse()){
      let size;try{size=fs.fstatSync(fd).size;}catch{continue;}
      const b=Buffer.alloc(size);fs.readSync(fd,b,0,size,0);const at=b.lastIndexOf(pattern);if(at>=0)return [fd,at,4+k.length];
    }
    throw Error('not on disk: '+key);
  };
  const flip=key=>{const [fd,offset,n]=locate(key),b=Buffer.alloc(1);fs.readSync(fd,b,0,1,offset+n+1);b[0]^=1;fs.writeSync(fd,b,0,1,offset+n+1);return fd;};
  return {s,l,writes,hook,locate,flip,metrics:()=>s.rootMetrics(),close(){try{s.close();}catch{}l?.close();}};
}
const eio=()=>Object.assign(new Error('injected read failure'),{code:'EIO'});

test('EIO: after an own write the next root first reads the whole work file against its digest (MR-238, MR-242), so a read failure there refuses WORK_FILE_IO / EIO; with a settled stamp and no file write since (a delete), an incremental root reads only the marked rows, and an extent with no mark refuses at the final full sweep',()=>{
  const t=open();
  for(let i=0;i<20;i++)t.s.put('agent',S(i),body(i));
  const clean=t.s.verifiedRoot();assert.equal(t.metrics().fullSweeps,1,'the first verified root is a full sweep');
  t.s.put('agent',S(20),body(20));t.s.put('agent',S(5),body(55));
  const reads=[];
  t.hook.fault=(op,{offset,length})=>{if(op!=='read')return;reads.push([offset,length]);throw eio();};
  let error;try{t.s.verifiedRoot();}catch(e){error=e;}
  t.hook.fault=undefined;
  assert.equal(error?.detail?.reason,'WORK_FILE_IO');assert.equal(error?.detail?.token,'EIO');
  assert.equal(reads.length,1,'the root stopped at its first read');
  // MR-238, MR-242 (a finding: before it, the first read was of a row written since the last root): the stamp the own
  // writes left is not settled, so the root first checks the whole file against the store's digest of its appends.
  assert.equal(reads[0][0],0,'the faulted read is the unsettled check\'s digest read, from the start of the file (MR-242)');
  assert.deepEqual([t.metrics().fullSweeps,t.metrics().unsettledChecks],[0,1],'refused by the incremental root, in its unsettled check');
  // the refusal leaves the store usable and makes the next root a full sweep.
  assert.match(t.s.verifiedRoot(),/^0x[0-9a-f]{64}$/);assert.equal(t.metrics().fullSweeps,1);
  t.close();
  // a settled stamp (the root taken more than 2 s after the last write) and a delete (no write to the file): the
  // incremental root reads only the deleted row's two neighbours; an extent with no mark is not read.
  const o=open();for(let i=0;i<20;i++)o.s.put('agent',S(i),body(i));sleep(2100);o.s.verifiedRoot();
  const [,old]=o.locate(S(3)),marked=[S(8),S(9),S(11),S(12)].map(k=>o.locate(k)[1]),seen=[];o.s.delete('agent',S(10));
  o.hook.fault=(op,{offset})=>{if(op!=='read')return;seen.push(offset);if(offset===old)throw eio();};
  assert.equal(reason(()=>o.s.verifiedRoot()),'OK','MR-123: an extent with no mark is not read by an incremental root with a settled stamp');
  assert.deepEqual([o.metrics().fullSweeps,o.metrics().unsettledChecks,o.metrics().authenticatedNonEventRows],[0,0,2]);
  assert.deepEqual([...new Set(seen)].sort((a,b)=>a-b),[...marked].sort((a,b)=>a-b),'only the marked rows (the deleted row\'s neighbours) and their order neighbours were read');
  o.s.requireFullSweep();
  assert.equal(reason(()=>o.s.verifiedRoot()),'WORK_FILE_IO','the final full sweep reads it and refuses');
  o.hook.fault=undefined;o.close();
  assert.match(clean,/^0x/);
});

test('EXTERNAL: a live row changed by a second write to the work file refuses WORK_FILE_MISMATCH at the next root, with and without a size change and in the same second; contrast: without the signal the root is returned',async()=>{
  for(const variant of ['same size','size change']){
    const t=open();for(let i=0;i<12;i++)t.s.put('agent',S(i),body(i,40));
    const clean=t.s.verifiedRoot();t.s.put('agent',S(12),body(12,40));const second=t.s.verifiedRoot();
    assert.equal(t.metrics().fullSweeps,0,variant+': an incremental root');
    const [fd]=t.locate(S(2)),before=stamp(fd);afterTick(before);t.flip(S(2)); // MR-236: a later clock tick than the store's last write
    if(variant==='size change')fs.writeSync(fd,Buffer.alloc(3,7),0,3,Number(before.size));
    const after=stamp(fd);assert.equal(after.size===before.size,variant==='same size');assert.notEqual(after.ctimeNs,before.ctimeNs,variant+': the external write has a ctime of its own');
    assert.equal(reason(()=>t.s.verifiedRoot()),WF,variant+': refused at the next root');
    assert.deepEqual([t.metrics().fullSweeps,t.metrics().fullSweepsBySignal],[1,1],variant+': the fstat signal made it a full sweep');
    t.flip(S(2));assert.equal(t.s.verifiedRoot(),second,variant+': restored, the root is the clean one');assert.notEqual(clean,second);
    t.close();
  }
  // the same second as the store's own last write: equal size, a ctime that differs only below the second.
  let shown;
  for(let attempt=0;attempt<20&&shown===undefined;attempt++){
    const t=open();for(let i=0;i<8;i++)t.s.put('agent',S(i),body(i,40));t.s.verifiedRoot();
    t.s.put('agent',S(8),body(8,40));
    const [fd,offset,n]=t.locate(S(1)),own=stamp(fd),b=Buffer.alloc(1);fs.readSync(fd,b,0,1,offset+n+1);b[0]^=1;
    let now=own;for(let i=0;i<50&&now.ctimeNs===own.ctimeNs;i++){if(i>0)sleep(1);fs.writeSync(fd,b,0,1,offset+n+1);now=stamp(fd);}
    const sameSecond=now.ctimeNs/1000000000n===own.ctimeNs/1000000000n&&now.mtimeNs/1000000000n===own.mtimeNs/1000000000n;
    if(sameSecond&&now.size===own.size&&now.ctimeNs!==own.ctimeNs){
      shown={own,now,refusal:reason(()=>t.s.verifiedRoot()),signal:t.metrics().fullSweepsBySignal};
    }
    t.close();
  }
  assert.ok(shown,'a same-second, same-size external write was produced');
  assert.equal(shown.refusal,WF,'refused at the next root');assert.equal(shown.signal,1);
  console.log('# f17 same-second external write',JSON.stringify(shown,(k,v)=>typeof v==='bigint'?String(v):v));
  // contrast: this class with the fstat comparison removed, its last root taken more than 2 s after its last write (a
  // settled stamp, so no unsettled check runs: MR-238): the root over the changed row is returned.
  const Blind=await faulted({store:[['if (!this.#fullPending && !sameStamp(stamp, this.#stamp))','if (false)']]});
  const c=open(Blind);for(let i=0;i<12;i++)c.s.put('agent',S(i),body(i,40));c.s.verifiedRoot();c.s.put('agent',S(12),body(12,40));sleep(2100);c.s.verifiedRoot();const good=c.s.verifiedRoot();
  {const [fd]=c.locate(S(2)),own=stamp(fd);afterTick(own);c.flip(S(2));}
  assert.equal(c.s.verifiedRoot(),good,'contrast: without the signal the root over the changed row is returned');
  assert.equal(c.metrics().unsettledChecks,0,'contrast: the stamp was settled');
  c.s.requireFullSweep();assert.equal(reason(()=>c.s.verifiedRoot()),WF,'contrast: its final full sweep refuses');
  c.close();
});

// One store, a same-size external write to S(2)'s last copy right after the decisive put and root (wait: after the clock tick
// of that root's stamp instead), then the next root: whether the stamp changed, the refusal, and which check made it.
const tickRun=(Store,wait)=>{
  const t=open(Store);for(let i=0;i<12;i++)t.s.put('agent',S(i),body(i,40));t.s.verifiedRoot();const [fd,offset,n]=t.locate(S(2)),b=Buffer.alloc(1);fs.readSync(fd,b,0,1,offset+n+1);b[0]^=1; // S(2) located and its flipped byte made before the tick window (the put of S(12) appends; checked below)
  tickStart();t.s.put('agent',S(12),body(12,40));t.s.verifiedRoot(); // the window: the decisive put and root, the stamp and the flip only
  const before=stamp(fd);if(wait)afterTick(before);fs.writeSync(fd,b,0,1,offset+n+1);const after=stamp(fd);assert.deepEqual(t.locate(S(2)),[fd,offset,n],'the flipped copy is still S(2)\'s last copy on disk');
  const same=after.size===before.size&&after.ctimeNs===before.ctimeNs&&after.mtimeNs===before.mtimeNs;
  const next=reason(()=>t.s.verifiedRoot()),m=t.metrics();
  let final='n/a';if(next==='OK'){t.s.requireFullSweep();final=reason(()=>t.s.verifiedRoot());}
  t.close();return {same,next,bySignal:m.fullSweepsBySignal,unsettled:m.unsettledChecks,final};
};

test('EXTERNAL, SAME TICK (MR-236, MR-238): a same-size external write in the clock tick of the store\'s last write leaves its fstat stamp unchanged, and the next root refuses it WORK_FILE_MISMATCH by the unsettled check; contrast: without the unsettled check the in-tick write is returned',async ctx=>{
  let shared=0;for(let i=0;i<100;i++)if(probeStamp().ctimeNs===probeStamp().ctimeNs)shared++;ctx.diagnostic('same-tick probe: two writes in a row to one file shared a ctime in '+shared+' of 100 pairs');if(shared===0){ctx.skip('0 of 100 probe pairs shared a stamp in this run (fine-grained file timestamps here, e.g. APFS): a same-tick external write could not be produced; the coarse-stamp protection is tested on Linux');return;}
  // the writes at the start of a tick, until the flip lands in that tick (the order EXTERNAL had before MR-236).
  // Twin-2 (Astra 20261212T233022Z): on exhaustion this is a SETUP failure (the precondition was not reached), never a skip and
  // never read as a failed detection; the message and the diagnostics carry every phase's attempts and completed landings.
  const used=[],landed={'unsettled check':[],contrast:[]};let phase='unsettled check';
  const sameTick=Store=>{let r,attempts=0;while(r===undefined&&attempts<500){attempts++;const x=tickRun(Store,false);if(x.same)r=x;}used.push(attempts);
    if(r===undefined){const report='phase "'+phase+'": no same-tick external write in '+attempts+' attempts; completed landings so far: '+Object.entries(landed).map(([k,v])=>k+' '+v.length+' (attempts '+(v.join(',')||'none')+')').join('; ');ctx.diagnostic('SETUP '+report);assert.fail('SETUP, not a detection result (MR-236): '+report);}
    landed[phase].push(attempts);return r;};
  // MR-238 (a flip, a finding: at e749b6eb the next root returned and only the final full sweep refused).
  for(let i=0;i<10;i++)assert.deepEqual(sameTick(CompactRecordStore),{same:true,next:WF,bySignal:0,unsettled:1,final:'n/a'},'same tick, run '+i+': refused at the next root by the unsettled check');
  const NoSettle=await faulted({store:[['this.#incrementalRoot(this.#stamp !== undefined && !settled(this.#stamp))','this.#incrementalRoot(false)']]});
  phase='contrast';
  assert.deepEqual(sameTick(NoSettle),{same:true,next:'OK',bySignal:0,unsettled:0,final:WF},'contrast: without the unsettled check the next root returns, the final full sweep refuses');ctx.diagnostic('same-tick attempts: max '+Math.max(...used)+' over '+used.length+' landings; per phase: '+Object.entries(landed).map(([k,v])=>k+' '+v.join(',')).join('; '));
});

// Twin-2 (Astra 20261212T233022Z): the same-tick case on EVERY machine, by a controlled stamp. A test copy of the store (faulted)
// takes its stamp's value through a seam that, once armed right before the decisive write, returns the value it saw first: an
// external write after it then leaves the store's stamp unchanged, exactly as a write in the same clock tick does on a coarse
// clock. No Core source changes; the real coarse-clock run above stays.
const STAMP_LINE='const takeStamp = (file: WorkFile): Stamp => { const wall = wallNs(), mono = process.hrtime.bigint(); return { file, value: file.changeStamp(), wallNs: wall, monoNs: mono }; };';
const STAMP_SEAM='const takeStamp = (file: WorkFile): Stamp => { const wall = wallNs(), mono = process.hrtime.bigint(); return { file, value: (globalThis as unknown as { __f17StampValue?: (f: WorkFile) => unknown }).__f17StampValue?.(file) ?? file.changeStamp(), wallNs: wall, monoNs: mono } as Stamp; };';
const controlledRun=Store=>{
  const t=open(Store);for(let i=0;i<12;i++)t.s.put('agent',S(i),body(i,40));t.s.verifiedRoot();
  let frozen;globalThis.__f17StampValue=f=>(frozen??=f.changeStamp());
  try{
    t.s.put('agent',S(12),body(12,40));t.s.verifiedRoot();t.flip(S(2));
    const next=reason(()=>t.s.verifiedRoot()),m=t.metrics();
    let final='n/a';if(next==='OK'){globalThis.__f17StampValue=undefined;t.s.requireFullSweep();final=reason(()=>t.s.verifiedRoot());}
    return {next,bySignal:m.fullSweepsBySignal,unsettled:m.unsettledChecks,final};
  }finally{globalThis.__f17StampValue=undefined;t.close();}
};
test('EXTERNAL, SAME TICK, controlled stamp (MR-236, MR-238; every machine): an external write that leaves the store\'s stamp unchanged is refused WORK_FILE_MISMATCH at the next root by the unsettled check; contrast: without the unsettled check the next root returns and only the final full sweep refuses',async()=>{
  const Controlled=await faulted({store:[[STAMP_LINE,STAMP_SEAM]]});
  for(let i=0;i<3;i++)assert.deepEqual(controlledRun(Controlled),{next:WF,bySignal:0,unsettled:1,final:'n/a'},'controlled same stamp, run '+i+': refused at the next root by the unsettled check');
  const ControlledNoSettle=await faulted({store:[[STAMP_LINE,STAMP_SEAM],['this.#incrementalRoot(this.#stamp !== undefined && !settled(this.#stamp))','this.#incrementalRoot(false)']]});
  assert.deepEqual(controlledRun(ControlledNoSettle),{next:'OK',bySignal:0,unsettled:0,final:WF},'contrast: without the unsettled check the next root returns, the final full sweep refuses');
});

test('EXTERNAL, AFTER THE TICK (MR-236): a same-size external write after the clock tick of the store\'s last write changes its fstat stamp, and the next root refuses it WORK_FILE_MISMATCH by that signal (every file system: split from SAME TICK, whose probe skips on nanosecond stamps; Astra 20261210T031537Z)',()=>{
  for(let i=0;i<10;i++)assert.deepEqual(tickRun(CompactRecordStore,true),{same:false,next:WF,bySignal:1,unsettled:0,final:'n/a'},'after the tick, run '+i+': the signal refuses at the next root');
});

test('CLOCK (MR-239): a stamp is settled only when taken at least 2 s after the change it shows, on a clock that did not step; a stamp in the future or a wall clock stepped back makes the next root check the whole file against the digest',()=>{
  const real=Date.now;
  try{
    const t=open();for(let i=0;i<8;i++)t.s.put('agent',S(i),body(i,40));sleep(2100);t.s.verifiedRoot();
    assert.equal(reason(()=>t.s.verifiedRoot()),'OK');assert.deepEqual([t.metrics().fullSweeps,t.metrics().unsettledChecks],[0,0],'settled: no check');
    // the wall clock stepped back 3 s after the settled stamp: its agreement with the monotonic clock is lost.
    Date.now=()=>real()-3000;
    const length=fs.fstatSync(t.locate(S(0))[0]).size;
    assert.equal(reason(()=>t.s.verifiedRoot()),'OK');assert.deepEqual([t.metrics().unsettledChecks,t.metrics().unsettledDigestBytes,t.metrics().unsettledDiskRows],[1,length,0],'a step back: the whole file checked against the digest');
    // a stamp in the future: the wall clock 10 s behind the file system's (writes stamped after "now").
    Date.now=()=>real()-10000;t.s.put('agent',S(9),body(9,40));sleep(2100);
    assert.equal(reason(()=>t.s.verifiedRoot()),'OK');assert.equal(t.metrics().unsettledChecks,1,'the own write\'s stamp is in the future');
    assert.equal(reason(()=>t.s.verifiedRoot()),'OK');assert.equal(t.metrics().unsettledChecks,1,'and so is the root\'s, 2 s later');
    t.close();
  }finally{Date.now=real;}
});

test('DIGEST (MR-242): the unsettled check reads the work file once against the running digest of the store\'s appends: a changed byte anywhere in it (a dead extent too) refuses WORK_FILE_MISMATCH; contrast: a copy checking every live disk row instead passes a dead-extent change',async()=>{
  const scenario=(Store,change)=>{
    const t=open(Store);for(let i=0;i<12;i++)t.s.put('agent',S(i),body(i,40));t.s.verifiedRoot();
    const [fd,deadAt]=t.locate(S(4));t.s.put('agent',S(4),body(44,40));t.s.put('agent',S(12),body(12,40));
    const b=Buffer.alloc(1);
    if(change==='dead'){fs.readSync(fd,b,0,1,deadAt+6);b[0]^=1;fs.writeSync(fd,b,0,1,deadAt+6);} // S(4)'s replaced extent
    else t.flip(S(2));
    const next=reason(()=>t.s.verifiedRoot()),m=t.metrics();t.close();
    return {next,unsettled:m.unsettledChecks,byDigest:m.unsettledDigestBytes>0};
  };
  // the fstat signal removed (a same-tick change leaves the stamp equal; the signal would otherwise fire on a later tick and
  // the full sweep, which reads only live rows, would decide): the unsettled check alone, by digest or row by row.
  const NoSignal=await faulted({store:[['if (!this.#fullPending && !sameStamp(stamp, this.#stamp))','if (false)']]});
  const NoSignalPerRow=await faulted({store:[['if (!this.#fullPending && !sameStamp(stamp, this.#stamp))','if (false)'],['if (work === undefined || !work.verifyAppended()) {','if (true) {']]});
  assert.deepEqual(scenario(NoSignal,'dead'),{next:WF,unsettled:1,byDigest:true},'the digest refuses a change to a dead extent');
  assert.deepEqual(scenario(NoSignal,'live'),{next:WF,unsettled:1,byDigest:true},'and to a live row');
  assert.deepEqual(scenario(NoSignalPerRow,'dead'),{next:'OK',unsettled:1,byDigest:false},'contrast: checking each live row does not read the dead extent');
  assert.deepEqual(scenario(NoSignalPerRow,'live'),{next:WF,unsettled:1,byDigest:false},'contrast: it refuses a live row change');
});

test('EXTERNAL, THEN OWN WRITE (F17-1): a byte changed by another writer and then an own write to the file refuses WORK_FILE_MISMATCH at the next root; contrast: without the pre-write compare the root is returned',async()=>{
  const NoCompare=await faulted({store:[['        if (this.#fullPending || file !== this.#work || remembered?.file !== file || remembered.value === undefined) return;','        return;']]});
  // MR-238: after an own write the next root also checks every live disk row (an unsettled stamp), so the contrast also
  // removes that check; NoCompare alone is refused at the next root by it.
  const NoCompareNoSettle=await faulted({store:[['        if (this.#fullPending || file !== this.#work || remembered?.file !== file || remembered.value === undefined) return;','        return;'],['this.#incrementalRoot(this.#stamp !== undefined && !settled(this.#stamp))','this.#incrementalRoot(false)']]});
  const scenario=(Store,writes)=>{
    const t=open(Store);for(let i=0;i<12;i++)t.s.put('agent',S(i),body(i,40));
    t.s.verifiedRoot();t.s.put('agent',S(12),body(12,40));t.s.verifiedRoot();
    {const [fd]=t.locate(S(2)),own=stamp(fd);afterTick(own);t.flip(S(2));assert.notEqual(stamp(fd).ctimeNs,own.ctimeNs,'the external write has a ctime of its own (MR-236)');}sleep(5);
    for(let w=0;w<writes;w++)t.s.put('agent',S(50+w),body(50+w,40)); // not index neighbours of row 2
    const next=reason(()=>t.s.verifiedRoot()),m=t.metrics();
    let final='n/a';if(next==='OK'){t.s.requireFullSweep();final=reason(()=>t.s.verifiedRoot());}
    t.close();return {next,fullSweeps:m.fullSweeps,bySignal:m.fullSweepsBySignal,final};
  };
  const out={};
  for(const writes of [1,3]){
    out['this class, '+writes]=scenario(CompactRecordStore,writes);
    out['contrast, '+writes]=scenario(NoCompareNoSettle,writes);out['no compare, '+writes]=scenario(NoCompare,writes);
    assert.deepEqual(out['this class, '+writes],{next:WF,fullSweeps:1,bySignal:1,final:'n/a'},writes+' own write(s): refused at the next root');
    assert.equal(out['contrast, '+writes].next,'OK','contrast: without the compare the root over the changed row is returned');
    assert.equal(out['contrast, '+writes].final,WF,'contrast: only the final full sweep refuses');
    assert.deepEqual(out['no compare, '+writes],{next:WF,fullSweeps:0,bySignal:0,final:'n/a'},'without the compare alone: refused at the next root by the unsettled check');
  }
  console.log('# f17 F17-1 '+JSON.stringify(out));
});

test('OWN WRITE: a row the store rewrote after a root is authenticated at the next root; a slab body changed after the rewrite refuses there with no fstat signal',()=>{
  // slab rows (bodies in memory): no work file at all.
  const t=open(CompactRecordStore,{bodyBudgetBytes:1024*1024});
  for(let i=0;i<10;i++)t.s.put('agent',S(i),body(i,20));
  t.s.verifiedRoot();
  t.s.put('agent',S(4),body(44,20));
  const root=t.s.verifiedRoot(),m=t.metrics();
  assert.deepEqual([m.fullSweeps,m.dirtyAuthenticated,m.authenticatedNonEventRows],[0,1,1],'only the rewritten row is authenticated');
  assert.equal(m.orderNeighbourReads,2,'and its two neighbours read for the order check');
  t.s.put('agent',S(4),body(45,20));
  // the rewritten body changed in its slab (the store's own memory): found by the dirty row's authentication.
  const pattern=Buffer.from('"n":45'),slab=[...t.s.privateBodyBuffers()].find(b=>Buffer.from(b.buffer,b.byteOffset,b.byteLength).lastIndexOf(pattern)>=0);
  const bytes=Buffer.from(slab.buffer,slab.byteOffset,slab.byteLength),at=bytes.lastIndexOf(pattern);bytes[at+5]^=1;
  assert.equal(reason(()=>t.s.verifiedRoot()),WF,'refused at the next root');
  assert.deepEqual([t.metrics().fullSweeps,t.metrics().fullSweepsBySignal],[0,0],'by the incremental root, no signal');
  bytes[at+5]^=1;assert.notEqual(t.s.verifiedRoot(),root);t.close();
  // disk rows: a replacement is a new extent, read at the next root.
  const d=open();for(let i=0;i<10;i++)d.s.put('agent',S(i),body(i,20));d.s.verifiedRoot();
  const since=d.writes.length;d.s.put('agent',S(7),body(77,20));const fresh=d.writes.slice(since).map(([,o,n])=>[o,o+n]),read=[];
  d.hook.fault=(op,{offset})=>{if(op==='read')read.push(offset);};
  d.s.verifiedRoot();d.hook.fault=undefined;
  // MR-238, MR-242 (a finding: before it, the root's first read was of the new extent): the own write left an unsettled
  // stamp, so the whole file is read once (one 64 KiB chunk here) against the digest; then the rewritten row, then its two
  // neighbours.
  assert.deepEqual([d.metrics().unsettledChecks,d.metrics().unsettledDiskRows,read[0]],[1,0,0]);
  assert.ok(d.metrics().unsettledDigestBytes>0&&d.metrics().unsettledDigestBytes<=64*1024,'one chunk');
  assert.ok(fresh.some(([a,b])=>read[1]>=a&&read[1]<b),'the first read after the check is of the new extent');
  assert.equal(d.metrics().authenticatedNonEventRows,1);d.close();
});

test('ORDER: the stale-key tripwire refuses at the next incremental root; swapped index entries refuse at the first root after a delete makes them adjacent to a marked row, and at the final full sweep',async()=>{
  // the r17 fault (the key cache keeps a deleted row's key when its id is reused), with a verified root before the delete.
  const Stale=await faulted({store:[['#uncache(id: number): void { this.#keys?.invalidate(id); this.#extents?.invalidate(id); }','#uncache(id: number): void { this.#extents?.invalidate(id); }']]});
  const f=open(Stale,{bodyBudgetBytes:64*1024*1024});
  for(const i of [10,20,30,40,50,60,70,80,90,100])f.s.put('agent',S(i),body(i));[...f.s.keys()];
  assert.match(f.s.verifiedRoot(),/^0x/);
  f.s.delete('agent',S(40));f.s.put('agent',S(95),body(95));
  for(const i of [41,42,43,44,45,46,47,48,49,51,52,53,54,55,56,57,58,59,91,92,93,94,96,97,98,99])f.s.put('agent',S(i),body(i));
  assert.equal(reason(()=>f.s.verifiedRoot()),WF,'the incremental root refuses the misplaced rows');assert.equal(f.metrics().fullSweeps,0);
  assert.equal(reason(()=>f.s.has('agent',S(10))),WF,'the store stays failed');f.close();
  // this class on the same program: every root equal to the parent's.
  const t=open(CompactRecordStore,{bodyBudgetBytes:64*1024*1024}),p=open(ParentRecordStore,{bodyBudgetBytes:64*1024*1024});
  for(const o of [t,p]){for(const i of [10,20,30,40,50,60,70,80,90,100])o.s.put('agent',S(i),body(i));[...o.s.keys()];}
  assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot());
  for(const o of [t,p]){o.s.delete('agent',S(40));o.s.put('agent',S(95),body(95));for(const i of [41,42,43,44,45,46,47,48,49,51,52,53,54,55,56,57,58,59,91,92,93,94,96,97,98,99])o.s.put('agent',S(i),body(i));}
  assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot());assert.equal(t.metrics().fullSweeps,0);t.close();p.close();
  // an index whose entries for 30 and 40 were swapped by the test (no store write): [10, 20, 40, 30, 50, 60].
  const Swap=await faulted({swap:true});
  for(const [deleted,expect] of [[20,'40 now follows 10 and precedes 30'],[50,'30 now precedes 60 and follows 40'],[undefined,'no write: the final full sweep']]){
    const o=open(Swap,{bodyBudgetBytes:64*1024*1024});
    for(const i of [10,20,30,40,50,60])o.s.put('agent',S(i),body(i));
    o.s.verifiedRoot();o.s.swapIndexForTest(2,3);
    assert.equal(reason(()=>o.s.verifiedRoot()),'OK','no row was written: the incremental root reads none');
    if(deleted!==undefined){o.s.delete('agent',S(deleted));assert.equal(reason(()=>o.s.verifiedRoot()),WF,expect);assert.equal(o.metrics().fullSweeps,0);}
    else{o.s.requireFullSweep();assert.equal(reason(()=>o.s.verifiedRoot()),WF,expect);assert.equal(o.metrics().fullSweeps,1);}
    o.close();
  }
});

test('COUNTERS: per root, authenticated rows follow the writes since the last root, event leaves the new events, hashes the suffix after the event block plus 64 plus 2 log2 leaves; every root equal to the unverified fold and to the parent class',()=>{
  const log=eventLog(),t=open(CompactRecordStore,{eventProvider:log.provider,bodyBudgetBytes:256*1024}),p=open(ParentRecordStore,{eventProvider:log.provider,bodyBudgetBytes:256*1024});
  for(let i=0;i<40;i++){log.add();for(const o of [t,p])o.s.put('agent','a'+String(i).padStart(4,'0'),body(i));}
  const totals={roots:0,authenticated:0,eventLeaves:0,hashes:0,bound:0,full:0};
  for(let round=0;round<600;round++){
    log.add();
    for(const o of [t,p]){o.s.put('role','r'+String(round).padStart(5,'0'),body(round));if(round%7===0)o.s.put('agent','a'+String(round%40).padStart(4,'0'),body(round+1000));if(round%11===5)o.s.delete('role','r'+String(round-5).padStart(5,'0'));}
    const root=t.s.verifiedRoot(),m=t.metrics();
    assert.equal(root,p.s.verifiedRoot(),'round '+round+': the parent class');assert.equal(root,t.s.root(),'round '+round+': the unverified fold');
    totals.roots++;totals.authenticated+=m.authenticatedNonEventRows;totals.eventLeaves+=m.eventLeaves;totals.hashes+=m.hashes;totals.full+=m.fullSweeps;
    const bound=m.suffixLeaves+64+2*Math.ceil(Math.log2(m.totalLeaves+1));totals.bound+=bound;
    if(round>0){
      assert.ok(m.authenticatedNonEventRows<=4,'round '+round+': authenticated '+m.authenticatedNonEventRows);
      // the fold: from the first changed leaf (rounded down to 64) to the end, plus the frontier's merges.
      assert.ok(m.hashes<=m.totalLeaves-m.resumedAtLeaf+2*Math.ceil(Math.log2(m.totalLeaves+1)),'round '+round+': hashes '+m.hashes+' from leaf '+m.resumedAtLeaf);
      if(round%7!==0){
        // no row before the event block written: the fold resumes within 64 leaves of the event block's end.
        assert.ok(m.eventLeaves<=1+64,'round '+round+': event leaves '+m.eventLeaves);
        assert.ok(m.hashes<=bound,'round '+round+': hashes '+m.hashes+' > '+bound);
      }
    }
  }
  console.log('# f17 counters',JSON.stringify(totals));
  assert.equal(totals.full,1,'one full sweep (the first root)');
  t.close();p.close();
});

const SEED=Number(process.env.IRONTRELLIS_TEST_F17_SEED??Math.floor(Math.random()*2**31));
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
test('MODEL: seeded programs with events, rows on both sides of the event block, replacements, deletes, moves and compactions: every verified root equal to the parent class and to the unverified fold',ctx=>{
  ctx.diagnostic('f17 model seed '+SEED);
  let roots=0,incremental=0,full=0,compactions=0;
  for(let run=0;run<4;run++){
    const r=rng(SEED+run),log=eventLog(),opts={eventProvider:log.provider,bodyBudgetBytes:[0,8*1024,64*1024,1024*1024][run],slabBytes:2*1024,compactionAllowanceBytes:4*1024};
    const stores=[open(ParentRecordStore,opts),open(CompactRecordStore,opts),open(CompactRecordStore,{...opts,keyCacheBytes:0,extentCacheBytes:0})];
    const kinds=['agent','duty','intent','role'];
    for(let op=0;op<1500;op++){
      const p=r(),kind=kinds[Math.floor(r()*kinds.length)],key=kind+':'+Math.floor(r()*40),size=Math.floor(r()*300);
      if(p<0.2)log.add();
      else if(p<0.62){const v={k:key,n:op,pad:'z'.repeat(size)};for(const o of stores)o.s.put(kind,key,v);}
      else if(p<0.78){for(const o of stores)o.s.delete(kind,key);}
      else if(p<0.8){for(const o of stores)o.s.commit();}
      else{
        const want=stores[0].s.verifiedRoot();
        for(const o of stores.slice(1)){assert.equal(o.s.verifiedRoot(),want,'seed '+(SEED+run)+' op '+op+': verified root');const m=o.metrics();if(m.fullSweeps)full++;else incremental++;assert.equal(o.s.root(),want,'seed '+(SEED+run)+' op '+op+': unverified fold');
  }
        roots++;
      }
    }
    compactions+=stores[1].s.metrics().workFileCompactions;
    for(const o of stores)o.close();
  }
  console.log('# f17 model seed',SEED,JSON.stringify({roots,incremental,full,compactions}));
  assert.ok(incremental>full&&compactions>0,'mostly incremental roots, with compactions');
});

test('SAMPLES, EPOCH: an event provider that grows counted memory during the fold, after the frontier peaked, is still seen with the frontier as per-leaf sampling sees it; contrast: without the backingEpoch() trigger that peak is missed',async()=>{
  const Every=await faulted({store:[['if(!record||live>sampledPeak){','if(true){']]});
  const NoEpoch=await faulted({store:[['if(record&&backingEpoch()!==sampledEpoch)sampledPeak=-1;',''],['if (sampledPeak === -1 || backingEpoch() !== sampledEpoch) sampleLedger();','if (sampledPeak === -1) sampleLedger();']]});
  const run=Store=>{
    const leaves=[];for(let i=0;i<352;i++)leaves.push(createHash('sha256').update('event '+i).digest());
    const extra=[],version=new BackingVersion();
    // the frontier's mark restarts when the level-8 cache segment is made (leaf 255) and reaches 7 hashes again at 319 leaves;
    // then (leaf 330) the provider makes 4 KiB of counted table memory, the frontier holds up to 7 hashes again (351 leaves)
    // without passing its mark, and ends with 3 (352 leaves).
    const provider={count:()=>leaves.length,leaf:p=>{if(p===330&&extra.length===0){extra.push(dedicatedBuffer(4096));version.bump();}return leaves[p];},record:p=>({p})};
    const t=open(Store,{eventProvider:provider,bodyBudgetBytes:1024*1024});
    t.l.registerCounted('extra',()=>extra,()=>version.value,'tables');
    const root=t.s.verifiedRoot(),seen=t.l.classifiedAllocationSamples();t.close();
    return {root,tables:seen.peaks.tables};
  };
  const sparse=run(CompactRecordStore),every=run(Every),noEpoch=run(NoEpoch);
  assert.equal(sparse.root,every.root);
  assert.equal(sparse.tables,every.tables,'the table peak per-leaf sampling records');
  assert.ok(noEpoch.tables<every.tables,'contrast: without the epoch trigger the peak is lower: '+noEpoch.tables+' < '+every.tables);
  console.log('# f17 samples epoch '+JSON.stringify({sparse:sparse.tables,everyLeaf:every.tables,withoutEpoch:noEpoch.tables}));
});

test('MEMORY: the dirty table and the fold cache are table memory the ledger counts, made only after a verified root',()=>{
  const log=eventLog(),t=open(CompactRecordStore,{eventProvider:log.provider,bodyBudgetBytes:1024*1024});
  for(let i=0;i<300;i++){log.add();t.s.put('role','r'+i,body(i));}
  const before=[...t.s.privateTableBuffers()].map(b=>b.byteLength),v0=t.s.tableBackingVersion;
  t.s.verifiedRoot();const m=t.metrics();
  const after=[...t.s.privateTableBuffers()].map(b=>b.byteLength);
  assert.ok(t.s.tableBackingVersion>v0,'the cache moved the table version');
  const added=after.reduce((a,b)=>a+b,0)-before.reduce((a,b)=>a+b,0);
  assert.equal(added,m.cacheBytes,'the fold cache is in the table buffers');
  assert.equal(m.totalLeaves,600);assert.equal(m.cachedBlocks,9);
  t.s.put('role','r-new',body(1));
  assert.equal(t.metrics().dirtyTableBytes,0,'no dirty table before the first write after a root');
  t.s.verifiedRoot();assert.equal(t.metrics().dirtyTableBytes,16384,'the dirty table: 4,096 ids');
  assert.ok([...t.s.privateTableBuffers()].some(b=>b.byteLength===16384),'shown to the ledger');
  t.l.sample();const tables=t.l.classifiedBacking?.()?.tables;
  console.log('# f17 memory',JSON.stringify({cacheBytes:m.cacheBytes,dirtyTableBytes:16384,ledgerTables:tables}));
  t.close();
});

test('SAMPLES: a verified root samples the ledger at each new frontier high-water mark only; every peak the ledger records equals a per-leaf sampling copy\'s, with fewer samples',async()=>{
  const Every=await faulted({store:[['if(!record||live>sampledPeak){','if(true){']]});
  const runs=[];
  for(const Store of [CompactRecordStore,Every]){
    const log=eventLog(),t=open(Store,{eventProvider:log.provider,bodyBudgetBytes:64*1024}),roots=[];
    for(let i=0;i<30;i++){log.add();t.s.put('agent','a'+String(i).padStart(3,'0'),body(i,30));}
    for(let round=0;round<200;round++){
      log.add();t.s.put('role','r'+String(round).padStart(4,'0'),body(round,round%50));
      if(round%9===0)t.s.put('agent','a'+String(round%30).padStart(3,'0'),body(round,90));
      if(round%13===4)t.s.delete('role','r'+String(round-4).padStart(4,'0'));
      roots.push(t.s.verifiedRoot());
    }
    const seen=t.l.classifiedAllocationSamples();runs.push({roots,peaks:seen.peaks,bounded:seen.bufferAndTextPeaks,samples:seen.samples});t.close();
  }
  assert.deepEqual(runs[0].roots,runs[1].roots,'the same roots');
  assert.deepEqual(runs[0].peaks,runs[1].peaks,'every class peak equal to per-leaf sampling');
  assert.deepEqual(runs[0].bounded,runs[1].bounded,'every bounded peak equal to per-leaf sampling');
  assert.ok(runs[0].samples<runs[1].samples,'fewer samples: '+runs[0].samples+' < '+runs[1].samples);
  console.log('# f17 samples',JSON.stringify({sparse:runs[0].samples,everyLeaf:runs[1].samples,peaks:runs[0].peaks}));
});

test('EVENTS: an event block that shrank, or whose last cached leaf changed, is refolded from the first leaf; every root equal to the parent class',()=>{
  const log=eventLog(),opts={eventProvider:log.provider,bodyBudgetBytes:1024*1024},t=open(CompactRecordStore,opts),p=open(ParentRecordStore,opts);
  for(let i=0;i<200;i++){log.add();for(const o of [t,p])o.s.put('role','r'+String(i).padStart(4,'0'),body(i));}
  assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot());log.add();assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot());
  assert.ok(t.metrics().resumedAtLeaf>0,'an incremental root resumes past the first leaf');
  log.leaves[log.leaves.length-1]=createHash('sha256').update('replaced').digest();
  assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot(),'a changed last leaf');assert.equal(t.metrics().resumedAtLeaf,0);
  log.leaves.pop();log.leaves.pop();
  assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot(),'a shorter event block');assert.equal(t.metrics().resumedAtLeaf,0);
  log.add();assert.equal(t.s.verifiedRoot(),p.s.verifiedRoot(),'appended again');
  t.close();p.close();
});

/** A copy of this class (and, with swap, of its index with a test-only entry swap) with source replacements. */
async function faulted({store=[],swap=false}){
  const dir=temp(),srcDir=new URL('../src/s1/',import.meta.url);
  const absolute=(text,base)=>text.replace(/from '(\.\.?\/[^']+)'/g,(_,rel)=>"from '"+new URL(rel,base).href+"'");
  let storeText=absolute(fs.readFileSync(new URL('compact-record-store.ts',srcDir),'utf8'),new URL('compact-record-store.ts',srcDir));
  for(const [from,to] of store){assert.equal(storeText.split(from).length,2,'the fault point is in the source once: '+from);storeText=storeText.replace(from,()=>to);}
  if(swap){
    let indexText=absolute(fs.readFileSync(new URL('compact-order-index.ts',srcDir),'utf8'),new URL('compact-order-index.ts',srcDir));
    const at='  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.#pool.privateMemoryBuffers();}';
    assert.equal(indexText.split(at).length,2);
    indexText=indexText.replace(at,()=>"  swapForTest(a:number,b:number):void{const find=(r:number):[Page,number]=>{for(const page of this.#pages){if(r<page.count)return [page,r];r-=page.count;}throw Error('rank');};const [pa,ia]=find(a),[pb,ib]=find(b),ra=this.#row(pa,ia),rb=this.#row(pb,ib);pa.bytes.writeUInt32LE(rb,ia*this.entryBytes+this.prefixBytes);pb.bytes.writeUInt32LE(ra,ib*this.entryBytes+this.prefixBytes);}\n"+at);
    const indexFile=path.join(dir,'compact-order-index.mts');fs.writeFileSync(indexFile,indexText);
    const imp="from '"+new URL('compact-order-index.ts',srcDir).href+"'";assert.equal(storeText.split(imp).length,2);
    storeText=storeText.replace(imp,()=>"from '"+pathToFileURL(indexFile).href+"'");
    const before='  commit(): void {';assert.equal(storeText.split(before).length,2);
    storeText=storeText.replace(before,()=>'  swapIndexForTest(a:number,b:number):void{(this.#index as any).swapForTest(a,b);}\n'+before);
  }
  const file=path.join(dir,'faulted-compact-record-store.mts');fs.writeFileSync(file,storeText);
  return (await import(pathToFileURL(file).href)).CompactRecordStore;
}
