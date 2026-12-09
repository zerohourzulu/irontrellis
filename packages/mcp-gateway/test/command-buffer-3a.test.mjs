// MEM-01 Stage 3A, commit "gateway borrow and connect; the custody gap" (Builder's coding agent, 18 Nov 2026). 3A note 01
// R06 and R07; PSEUDOCODE-06 A1 (borrowCommandBuffers, connect, scope.close) and common custody; RULINGS-06 S3-03;
// RULINGS-07 blind 6; TESTS-06 A1 (gateway rows) and A1b.
// R06: a borrow consumes its input once, validates every view in the same batch (OWNER_LEDGER_SHARED_BACKING in the
// test build), commits refs, grants and bytes together, moves every connection's issued counter when the buffer set
// changes, then notifies; a failed notification undoes the borrow and keeps the undo's errors attached. A connection
// registers a counted (still dynamic) provider; disconnect and a failed connect detach its mover and observer, empty it
// and move its counter; the scope's close moves the active counters before any later sample.
// R07: the acquisition's cleanup duty is held until the wrapper exists, and releases are drained one by one.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createLocalDomain,createLocalOwner,openLocalOwner,loadOwnerKeyFile,ownerKeyPathFor,anchorHead,localAnchorLog,anchorsPathFor} from '@ramex-labs/irontrellis';
import {openHistoryStore} from '../../core/dist/store.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {dedicatedBuffer} from '../../core/dist/staging-buffer.js';
import {primaryCleanupFailure} from '../../core/dist/mem-internal/cleanup-error.js';
import {setLedgerSeamsForTests} from '../../core/test/support/seams-live.mjs';
import {withCommandBufferAccounting,borrowCommandBuffers,connectCommandBuffers,captureCommandBufferInputs,lendCommandReadBuffer} from '../dist/command-buffer-accounting.js';
import {openGatewayCoreFacts} from '../dist/held-core-facts.js';
import {openCommonInspectHistoryFacts} from '../dist/inspect-history-facts.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-borrow-'))));
const shared=e=>e instanceof Error&&e.message==='OWNER_LEDGER_SHARED_BACKING'&&e.code===undefined&&e.detail===undefined;
const gatewayBytes=l=>l.sample().trackedOwnedBackingBytes;
/** A stage-3A ledger whose sample() throws the queued errors, one per call, when the filter matches the call's stack. */
class FaultLedger extends OwnerMemoryLedger{
  queue=[];filter=()=>true;samples=0;
  constructor(){super({stage3A:true});}
  arm(errors,filter=()=>true){this.queue=[...errors];this.filter=filter;}
  sample(){this.samples++;if(this.queue.length&&this.filter(new Error().stack??''))throw this.queue.shift();return super.sample();}
}
const restoreSeams=()=>setLedgerSeamsForTests(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:undefined);

test('A1 gateway: a dedicated whole, a live subview and an alias are accepted and the store counted once; once released, its subview is refused (expired grant)',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  const out=withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),w=dedicatedBuffer(64);
    const r1=borrowCommandBuffers([w]),r2=borrowCommandBuffers([w.subarray(8,16)]),r3=borrowCommandBuffers([new Uint8Array(w.buffer)]);
    const live=gatewayBytes(l);r3();r2();r1();
    assert.throws(()=>borrowCommandBuffers([w.subarray(8,16)]),shared);
    const after=gatewayBytes(l);disconnect();return {live,after};});
  assert.equal(out.live,64);assert.equal(out.after,0);assert.equal(captureCommandBufferInputs(out).peakBytes,64);
});
test('a reused file reader keeps its accounting slots but expires each whole-buffer grant',()=>{
  const ledger=new OwnerMemoryLedger({stage3A:true});
  let deletes=0;
  const result=withCommandBufferAccounting(()=>{
    const disconnect=connectCommandBuffers(ledger),initial=lendCommandReadBuffer(64);
    const store=initial.buffer.buffer;initial.release();
    const original=Map.prototype.delete;
    Map.prototype.delete=function(key){if(key===store)deletes++;return original.call(this,key);};
    try {
      for(let i=0;i<100;i++){
        const loan=lendCommandReadBuffer(64);
        assert.equal(loan.buffer.buffer,store);
        const release=borrowCommandBuffers([loan.buffer]),sub=loan.buffer.subarray(1);
        borrowCommandBuffers([sub])();release();
        assert.throws(()=>borrowCommandBuffers([sub]),shared);
        loan.release();
      }
      assert.equal(gatewayBytes(ledger),64);
    } finally { Map.prototype.delete=original;disconnect(); }
    return {};
  });
  assert.equal(captureCommandBufferInputs(result).peakBytes,64);
  assert.equal(deletes,0,'pool accounting slots survive across files in the same command');
});
test('A1 gateway: pool subviews and a full-span view forged over the pool are refused at the borrow, before anything is counted; outside a command scope a borrow stays the head no-op',()=>{
  const out=withCommandBufferAccounting(()=>{
    assert.throws(()=>borrowCommandBuffers([Buffer.from('ab'),Buffer.from('cd')]),shared);
    assert.throws(()=>borrowCommandBuffers([new Uint8Array(Buffer.from('ef').buffer)]),shared);return {};});
  assert.equal(captureCommandBufferInputs(out).peakBytes,0);
  assert.equal(typeof borrowCommandBuffers([Buffer.from('gh')]),'function');
});
test('A1 gateway: a subview and its whole borrowed in the same batch are accepted in either order',()=>{
  const out=withCommandBufferAccounting(()=>{const w=dedicatedBuffer(20);borrowCommandBuffers([w.subarray(2,6),w])();borrowCommandBuffers([w,w.subarray(3)])();return {};});
  assert.equal(captureCommandBufferInputs(out).peakBytes,20);
});
test('A1b: a one-shot iterable is consumed once; every distinct store is counted on the first sample, zero after release; nested borrows overlap a whole and a slice',()=>{
  class Spy extends OwnerMemoryLedger{seen=[];sample(){const s=super.sample();this.seen.push(s.trackedOwnedBackingBytes);return s;}}
  const l=new Spy({stage3A:true}),marks=[];
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),a=dedicatedBuffer(40),b=dedicatedBuffer(24);let pulls=0;
    const once=(function*(){pulls++;yield a;yield a.subarray(4,8);yield b;})();
    const release=borrowCommandBuffers(once);assert.equal(pulls,1);marks.push(l.seen.at(-1));
    const inner=borrowCommandBuffers([a.subarray(0,10)]);marks.push(l.seen.at(-1));
    inner();marks.push(l.seen.at(-1));release();marks.push(l.seen.at(-1));disconnect();return {};});
  assert.deepEqual(marks,[64,64,64,0]);
});
test('A1b: Error(OBSERVER_FAULT) during the first notification is primary (the same object, no position); the borrow is undone, no stray ref, grant or mover',()=>{
  const l=new FaultLedger(),fault=new Error('OBSERVER_FAULT');
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),w=dedicatedBuffer(32);l.arm([fault]);
    let caught;assert.throws(()=>{try{borrowCommandBuffers([w]);}catch(e){caught=e;throw e;}},e=>e===fault);
    assert.equal(caught,fault);assert.equal(Object.hasOwn(fault,'cleanupErrors'),false);assert.equal(fault.detail,undefined);
    assert.equal(gatewayBytes(l),0,'no stray ref');
    assert.throws(()=>borrowCommandBuffers([w.subarray(1)]),shared,'no stray grant');
    disconnect();return {};});
});
test('A1b: when the undo\'s own notification fails too, that error is attached to the primary, in order (never swallowed)',()=>{
  const l=new FaultLedger(),first=new Error('OBSERVER_FAULT'),second=new Error('OBSERVER_FAULT_AGAIN');
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l);l.arm([first,second]);
    assert.throws(()=>borrowCommandBuffers([dedicatedBuffer(8)]),e=>e===first&&Array.isArray(e.cleanupErrors)&&e.cleanupErrors.length===1&&e.cleanupErrors[0]===second);
    assert.equal(gatewayBytes(l),0);disconnect();return {};});
});
test('A1 connect: disconnect empties the connection and moves its counter; a borrow outliving the connection ignores the removed mover',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),w=dedicatedBuffer(16),release=borrowCommandBuffers([w]);
    assert.equal(gatewayBytes(l),16);disconnect();assert.equal(gatewayBytes(l),0,'a disconnected connection is empty at the next sample');
    release();assert.equal(gatewayBytes(l),0);return {};});
});
test('A1 connect: a failed connect keeps its error primary, detaches the mover and the observer and empties the connection',()=>{
  const l=new FaultLedger(),fault=new Error('CONNECT_FAULT');l.arm([fault]);
  const out=withCommandBufferAccounting(()=>{assert.throws(()=>connectCommandBuffers(l),e=>e===fault&&!Object.hasOwn(e,'cleanupErrors'));
    const before=l.samples,release=borrowCommandBuffers([dedicatedBuffer(12)]);release();
    assert.equal(l.samples,before,'the failed connection observes nothing');return {};});
  assert.equal(captureCommandBufferInputs(out).peakBytes,12);assert.equal(gatewayBytes(l),0);
});
test('A1 scope close: a scope that ends with a live connection fails (COMMAND_BUFFER_SCOPE_LEAK) and the counter moves before any later sample',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  assert.throws(()=>withCommandBufferAccounting(()=>{connectCommandBuffers(l);borrowCommandBuffers([dedicatedBuffer(16)]);assert.equal(gatewayBytes(l),16);return {};}),e=>e instanceof Error&&e.message==='COMMAND_BUFFER_SCOPE_LEAK');
  assert.equal(gatewayBytes(l),0);
});
test('A1 dense audit: the counted gateway provider never hides a change (borrow, nested release, disconnect)',()=>{
  setLedgerSeamsForTests({denseAudit:true});
  try{const l=new OwnerMemoryLedger({stage3A:true});
    withCommandBufferAccounting(()=>{const d=connectCommandBuffers(l),a=dedicatedBuffer(10),b=dedicatedBuffer(6);
      const ra=borrowCommandBuffers([a]);l.sample();const rb=borrowCommandBuffers([b,a.subarray(1)]);l.sample();rb();l.sample();ra();assert.equal(gatewayBytes(l),0);
      const rc=borrowCommandBuffers([b]);l.sample();d();assert.equal(gatewayBytes(l),0);rc();return {};});
    l.classifiedBacking();}
  finally{restoreSeams();}
});

// ---------- R07: the custody gap and the release drain ----------
let tick=1000;const now=()=>++tick;
async function heldHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
/** Records every stage-3A ledger's close outcome (the core dist class the gateway uses). */
function watchCloses(){const P=OwnerMemoryLedger.prototype,original=P.close,seen=new Map();
  P.close=function(...a){try{return original.apply(this,a);}finally{const o=this.closeOutcome();if(o.disposition!=='UNRECORDED')seen.set(this,o.disposition);}};
  return {seen,restore:()=>{P.close=original;}};}
test('R07 (blind 6): a failure between acquisition and wrapper construction keeps its primary, poisons and closes the acquisition once (FAILED)',async()=>{
  const h=await heldHistory(),w=temp();let faults=0;
  const options={workParent:w,bodyBudgetBytes:0,workFault:()=>{if(faults++===0)options.storageBinding={slot:5};}};
  const watch=watchCloses();
  try{assert.throws(()=>openCommonInspectHistoryFacts(h,options),e=>e?.code==='INVALID_INPUT'&&!Object.hasOwn(e,'cleanupErrors'));}
  finally{watch.restore();}
  assert.ok(faults>0,'the work hook ran during the acquisition');
  assert.deepEqual([...watch.seen.values()],['FAILED'],'one stage-3A acquisition, closed once, FAILED');
});
test('R07 (blind 6): at an open failure every pending release is drained, each in its own try; a failing release is attached and the rest still run',async()=>{
  const h=await heldHistory();fs.writeFileSync(h+'.migrated','not a migration\n',{mode:0o600});assert.ok(fs.existsSync(h+'.head'),'two companions are borrowed: .head and .migrated');
  const fault=new Error('RELEASE_FAULT'),watch=watchCloses();let caught,threw=false;
  const original=OwnerMemoryLedger.prototype.sample;let armed=true;
  OwnerMemoryLedger.prototype.sample=function(...a){if(armed&&/at release \([^)]*command-buffer-accounting[\s\S]*at releaseBytes /.test(new Error().stack??'')){armed=false;throw fault;}return original.apply(this,a);};
  const workFault=new Error('WORK_EIO');
  try{withCommandBufferAccounting(()=>{try{openGatewayCoreFacts(h,{workParent:temp(),bodyBudgetBytes:0,workFault:()=>{throw workFault;}},false);}catch(e){threw=true;caught=e;}return {};});}
  finally{OwnerMemoryLedger.prototype.sample=original;watch.restore();}
  assert.ok(threw&&caught!==fault,'the open failure stays primary');
  assert.equal(armed,false,'a release notification failed');
  assert.equal(caught.cleanupErrors.filter(e=>e===fault).length,1,'the failing release is attached once');
  assert.deepEqual([...watch.seen.values()],['INELIGIBLE'],'one disposition; the open failed before the format-2 route was established, so the ledger closes plainly');
});
test('R07 component: holdUntilWrapped keeps a thrown undefined, poisons before the one close, and attaches the close error in order',async()=>{
  const {holdUntilWrapped}=await import('../dist/held-core-facts.js');assert.equal(typeof holdUntilWrapped,'function','the gap helper exists');
  const fake=(closeError)=>{const calls=[];return {calls,ledger:{poison(){calls.push('poison');}},close(){calls.push('close');if(closeError!==undefined)throw closeError;}};};
  const a=fake();let threw=false,value='unset';try{holdUntilWrapped(a,()=>{throw undefined;});}catch(e){threw=true;value=e;}
  assert.equal(threw,true);assert.equal(value,undefined);assert.deepEqual(a.calls,['poison','close']);
  const closeFault=new Error('CLOSE_FAULT'),gap=new Error('GAP'),b=fake(closeFault);
  assert.throws(()=>holdUntilWrapped(b,()=>{throw gap;}),e=>e===gap&&e.cleanupErrors.length===1&&e.cleanupErrors[0]===closeFault);
  const c=fake(closeFault);let wrapped;try{holdUntilWrapped(c,()=>{throw undefined;});}catch(e){wrapped=e;}
  assert.ok(wrapped instanceof AggregateError&&wrapped.message==='FACTS_AND_CLOSE_FAILED'&&wrapped.errors.length===2&&wrapped.errors[0]===undefined&&wrapped.errors[1]===closeFault);
  assert.equal(primaryCleanupFailure(wrapped),undefined);
  const d=fake();assert.equal(holdUntilWrapped(d,x=>x===d?'wrapped':'no'),'wrapped');assert.deepEqual(d.calls,[],'a built wrapper takes over the duty');
});
