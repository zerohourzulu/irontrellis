// MEM-01 Stage 3A, fix M8 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). A1b; R06/R07; blind-6; common
// custody ("an individual attempt for each duty"). Before: an ordinary release stopped at the first throwing mover or
// observer (with two connected ledgers a failing first observer meant the second never saw the release); the connection's
// provider was installed before a fallible text registration, outside the rollback; and the packed decoder's unprotected
// finalizers skipped the remaining output releases and the input release when one release failed. Now every duty gets
// its own attempt, errors kept in execution order with the first primary, and decodeSegment's public translation stays.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {dedicatedBuffer} from '../../core/dist/staging-buffer.js';
import {withCommandBufferAccounting,borrowCommandBuffers,borrowCommandText,connectCommandBuffers} from '../dist/command-buffer-accounting.js';
import {decodeSegment,encodeSegment,parseIndex} from '../dist/pack-format.js';

/** A stage-3A ledger that records its samples (when armed) and throws once at the n-th matching one. */
class Observer extends OwnerMemoryLedger{
  constructor(id,order){super({stage3A:true});this.id=id;this.order=order;this.plan=undefined;this.armed=false;}
  sample(){if(this.armed){this.order.push(this.id);const p=this.plan;if(p!==undefined&&p.filter(new Error().stack??'')&&--p.n===0){this.plan=undefined;throw p.error;}}return super.sample();}
}
for(const kind of ['text','buffers'])
test(`M8 ${kind} release with two connected ledgers: the first observer fails, the second still sees the release; the first error is primary; the release drained`,()=>{
  const order=[],a=new Observer(1,order),b=new Observer(2,order),fault=new Error('RELEASE_OBSERVER');
  withCommandBufferAccounting(()=>{const da=connectCommandBuffers(a),db=connectCommandBuffers(b);
    const release=kind==='text'?borrowCommandText('two words'):borrowCommandBuffers([dedicatedBuffer(16)]);
    a.armed=b.armed=true;a.plan={error:fault,n:1,filter:()=>true};
    assert.throws(()=>release(),e=>e===fault&&!Object.hasOwn(e,'cleanupErrors'));
    a.armed=b.armed=false;
    assert.deepEqual(order,[1,2],'both observers notified, in order');
    assert.equal(b.sample().trackedOwnedBackingBytes,0,'the release drained');
    db();da();return {};});
});
test('M8 release: when both observers fail, the first error is primary and the second attached in execution order',()=>{
  const order=[],a=new Observer(1,order),b=new Observer(2,order),fa=new Error('FIRST'),fb=new Error('SECOND');
  withCommandBufferAccounting(()=>{const da=connectCommandBuffers(a),db=connectCommandBuffers(b),release=borrowCommandBuffers([dedicatedBuffer(8)]);
    a.armed=b.armed=true;a.plan={error:fa,n:1,filter:()=>true};b.plan={error:fb,n:1,filter:()=>true};
    assert.throws(()=>release(),e=>e===fa&&Array.isArray(e.cleanupErrors)&&e.cleanupErrors.length===1&&e.cleanupErrors[0]===fb);
    a.armed=b.armed=false;db();da();return {};});
});
test('M8 connect: a failed second registration (the text bound) detaches the connection: its provider shows nothing and it observes nothing',()=>{
  class TextFault extends OwnerMemoryLedger{fault=new Error('TEXT_REGISTRATION');samples=0;registerTextBound(){throw this.fault;}sample(){this.samples++;return super.sample();}}
  const l=new TextFault({stage3A:true});
  withCommandBufferAccounting(()=>{assert.throws(()=>connectCommandBuffers(l),e=>e===l.fault&&!Object.hasOwn(e,'cleanupErrors'));
    const before=l.samples,release=borrowCommandBuffers([dedicatedBuffer(24)]);
    assert.equal(l.samples,before,'the failed connection observes nothing');
    assert.equal(l.sample().trackedOwnedBackingBytes,0,'its provider shows nothing');release();return {};});
});
const H=c=>'0x'+c.repeat(64),opId=i=>'mcp:'+i.toString(16).padStart(64,'0'),stem=id=>id.slice(4),identity={seq:7,historyId:H('a'),storageId:H('b')};
const history={admissionEventId:'event:admit',admissionPosition:10,final:{kind:'CONSUMPTION',eventId:'event:final',position:12,status:'SUBMITTED'},termsCommitment:H('c'),reportDigest:H('d'),retention:{storageId:H('b'),policy:'default'}};
const item=i=>({operationId:opId(i),history,files:[{name:`${stem(opId(i))}.attempt.json`,bytes:Buffer.from(`{"n":${i}}`)},{name:`barriers/${stem(opId(i))}/barrier-0.json`,bytes:Buffer.from('{"barrier":0}')}]});
test('M8 packed segment: a failed release of the first output borrow still releases every other output and the input; the public refusal stays PACK_INVALID; no borrow leaks out of the scope',()=>{
  const enc=encodeSegment(identity,1000,[item(1),item(2)]),index=parseIndex(enc.indexBytes),expected={seq:7,historyId:H('a'),storageBound:id=>id===H('b')};
  const order=[],l=new Observer(1,order),fault=new Error('OUTPUT_RELEASE');
  // The releases called directly from the decoder: four body releases, then the four output releases, then the input.
  const direct=stack=>/\n\s+at release \([^)]*command-buffer-accounting\.js[^\n]*\n\s+at decodeSegmentUnsafe /.test(stack);
  const out=withCommandBufferAccounting(()=>{const d=connectCommandBuffers(l);l.armed=true;l.plan={error:fault,n:5,filter:direct};
    let thrown;assert.throws(()=>decodeSegment(enc.bytes,index,expected),e=>{thrown=e;return e?.code==='PACK_INVALID';});
    l.armed=false;assert.equal(l.plan,undefined,'the first output release failed');
    assert.equal(l.sample().trackedOwnedBackingBytes,0,'every output and the input were released');d();return {thrown};});
  assert.equal(out.thrown.code,'PACK_INVALID');
});
test('M8 packed segment control: an unfaulted decode returns every item; nothing stays borrowed',()=>{
  const enc=encodeSegment(identity,1000,[item(1),item(2)]),index=parseIndex(enc.indexBytes),expected={seq:7,historyId:H('a'),storageBound:id=>id===H('b')};
  const l=new OwnerMemoryLedger({stage3A:true});
  withCommandBufferAccounting(()=>{const d=connectCommandBuffers(l);const items=decodeSegment(enc.bytes,index,expected);assert.deepEqual(items.map(x=>x.operationId),[opId(1),opId(2)]);assert.equal(l.sample().trackedOwnedBackingBytes,0);d();return {};});
});
