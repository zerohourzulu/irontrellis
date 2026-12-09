// MEM-01 Stage 3A, fix H3 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). 3A note R14; DESIGN-06 A3-A5;
// PSEUDOCODE-06 common custody ("Check sticky state on ordinary entry and iterator resume"; "Never replace a thrown operation")
// and A3 ("On any partial commit poison and dispose"). Before: after a failed spill the pending map accepted more rows; after
// a failed retirement too; reject() could throw from its first duty (the index discard), so the shared apply wrapper
// (replay.ts, unchanged) never rethrew the commit's own error; and the ledger's sampled scope wrapped an operation error and
// its exit-sample error in a plain aggregate. Now: a sticky first failure (the same value on every later read or write),
// reject() never throws on a stage-3A ledger and attaches its disposal errors to the rethrown failure in order, and the
// sampled scope keeps the operation's own error primary. Option-off ledgers keep today's shapes (D7, last row).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {PendingLogicalMap,PENDING_UNITS} from '../src/pending-logical-map.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {BackingVersion} from '../src/backing-version.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {applyEvent} from '../src/replay.ts';
import {createLocalDomain,createLocalOwner} from '../src/owner.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-h3-')));
const row=(key='k',sequence=0)=>({name:'n',key,present:true,wasPresent:false,sequence});
const big=()=>row('x'.repeat(PENDING_UNITS));
/** A stage-3A ledger whose sample() throws the armed error once (when the filter matches the call's stack). */
class Faulty extends OwnerMemoryLedger{
  armed=undefined;filter=()=>true;
  constructor(stage3A=true){super(stage3A?{stage3A:true}:{});}
  arm(error,filter=()=>true){this.armed={error};this.filter=filter;}
  sample(){const a=this.armed;if(a!==undefined&&this.filter(new Error().stack??'')){this.armed=undefined;throw a.error;}return super.sample();}
}
const sticky=(p,first)=>{
  for(const [name,op] of [['set',()=>p.set('next',row('next',1))],['get',()=>p.get('k')],['has',()=>p.has('k')],['delete',()=>p.delete('k')],['values',()=>[...p.values()]]])
    assert.throws(op,e=>e===first,name+' rethrows the first failure');
};

test('H3 pending map: after a failed spill (its first sample throws) every later read and write rethrows that same value; no row is added; close disposes; the ledger closes FAILED',()=>{
  const l=new Faulty(),p=new PendingLogicalMap(temp(),l);p.set('k',row());l.latchSealEligibility();
  const OBSERVATION=new Error('observation');l.arm(OBSERVATION);
  assert.throws(()=>p.set('large',big()),e=>e===OBSERVATION);
  assert.equal(p.size,1,'the failed spill installed nothing');assert.equal(p.installed,undefined);
  sticky(p,OBSERVATION);
  assert.equal(p.size,1,'no further row was added');
  p.close();assert.equal(l.workFileInputs().activeFileInstances,0,'the unpublished candidate was closed; no file duty is left');
  l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('H3 pending map: after a failed retirement (the old spill close throws) every later read and write rethrows it',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),p=new PendingLogicalMap(temp(),l);p.set('large',big());
  const spill=p.installed;assert.ok(spill!==undefined,'spilled');
  const RETIRE=new Error('RETIRE_CLOSE'),close=spill.close.bind(spill);spill.close=()=>{close();throw RETIRE;};
  assert.throws(()=>p.clear(),e=>e===RETIRE);assert.equal(p.installed,undefined);assert.equal(p.size,0);
  sticky(p,RETIRE);
  assert.doesNotThrow(()=>p.close(),'disposal still runs');
  l.close();assert.equal(l.closeOutcome().disposition,'INELIGIBLE','never latched; the poison shows only on a latched ledger');
});
test('H3 pending map: a failure of the installed spill itself (its write) is sticky too',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),p=new PendingLogicalMap(temp(),l);p.set('large',big());
  const WRITE=new Error('SPILL_WRITE');p.installed.set=()=>{throw WRITE;};
  assert.throws(()=>p.set('again',row('again',1)),e=>e===WRITE);
  sticky(p,WRITE);p.close();l.close();
});

let tick=1000;const now=()=>++tick;
async function events(){
  const historyFile=path.join(temp(),'history.jsonl');
  const owner=await createLocalOwner({historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()});
  await owner.createAgent({id:'agent:1'});await owner.flush();owner.close();
  return fs.readFileSync(historyFile,'utf8').trim().split('\n').map(l=>JSON.parse(l).event);
}
test('H3 replay: a commit failure with a spill installed, then a failed retirement and a failed refusal sample: the shared apply wrapper rethrows the commit error itself, with both attached in order; the runtime stays stopped and the map refuses; every file duty closes; FAILED',async()=>{
  const raw=await events(),l=new Faulty(),state=createOrdinaryReplayState(FORMAT2);
  installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});const rt=entityRuntime(state);l.latchSealEligibility();
  const COMMIT=new Error('COMMIT_FAULT'),RETIRE=new Error('RETIRE_CLOSE'),SAMPLE=new Error('REFUSE_SAMPLE');
  rt.store.commit=()=>{rt.index.set('ns','x'.repeat(PENDING_UNITS));const spill=rt.index.pending.installed;assert.ok(spill!==undefined,'a spill is installed');
    const close=spill.close.bind(spill);spill.close=()=>{close();throw RETIRE;};l.arm(SAMPLE,stack=>/\.refuse \(/.test(stack));throw COMMIT;};
  let thrown;assert.throws(()=>applyEvent(state,raw[0]),e=>{thrown=e;return true;});
  assert.equal(thrown,COMMIT,'the commit error itself reaches the caller (replay.ts rethrow)');
  assert.deepEqual(thrown.cleanupErrors,[RETIRE,SAMPLE],'retirement then refusal-sample errors, attached in order');
  assert.equal(l.armed,undefined,'the refusal sample ran and threw');
  assert.equal(rt.stopped,true);
  assert.throws(()=>rt.begin(),e=>e instanceof Error&&e.message==='ENTITY_EVENT_PHASE','the runtime refuses a later event');
  assert.throws(()=>rt.index.pending.set('later',row('later',2)),e=>e===RETIRE,'the map refuses with its own first failure');
  rt.close();
  assert.equal(l.workFileInputs().activeFileInstances,0,'every registered work file closed');
  l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('H3 ledger scope: on a stage-3A ledger an operation error keeps its identity: a failing exit sample (sampled scope) or exit validation (stable read) is attached',()=>{
  const l=new Faulty(),OP=new Error('OPERATION'),EXIT=new Error('EXIT_SAMPLE');
  assert.throws(()=>l.withScratch('',[],()=>{l.arm(EXIT);throw OP;}),e=>e===OP&&e.cleanupErrors?.length===1&&e.cleanupErrors[0]===EXIT);
  const s=new Faulty(),buffers=[dedicatedBuffer(8)],version=new BackingVersion();s.registerCounted('p',()=>buffers,()=>version.value,'tables');s.sample();
  const READ=new Error('READ');
  assert.throws(()=>s.withStableBacking(()=>{buffers.push(dedicatedBuffer(8));version.bump();throw READ;}),e=>e===READ&&e.cleanupErrors?.length===1&&e.cleanupErrors[0] instanceof Error&&e.cleanupErrors[0].message==='OWNER_LEDGER_STABLE_BACKING_CHANGED','a stable read: the read error stays primary, the exit validation error is attached');
});
test('H3 option off (D7): the sampled scope still throws the plain aggregate, and reject() still throws its discard error',()=>{
  const l=new Faulty(false),OP=new Error('OPERATION'),EXIT=new Error('EXIT_SAMPLE');
  assert.throws(()=>l.withScratch('',[],()=>{l.arm(EXIT);throw OP;}),e=>e instanceof AggregateError&&e.message==='OWNER_LEDGER_OPERATION_AND_SAMPLE_FAILED'&&e.errors[0]===OP&&e.errors[1]===EXIT);
  const s=new Faulty(false),buffers=[new Uint8Array(8)],version=new BackingVersion();s.registerCounted('p',()=>buffers,()=>version.value,'tables');s.sample();
  const READ=new Error('READ');
  assert.throws(()=>s.withStableBacking(()=>{buffers.push(new Uint8Array(8));version.bump();throw READ;}),e=>e instanceof AggregateError&&e.message==='OWNER_LEDGER_READ_AND_VALIDATION_FAILED'&&e.errors[0]===READ&&e.errors[1]?.message==='OWNER_LEDGER_STABLE_BACKING_CHANGED');
  const state=createOrdinaryReplayState(FORMAT2),ledger=new OwnerMemoryLedger();installEntityRuntime(state,{memoryLedger:ledger,tempParent:temp()});const rt=entityRuntime(state);
  const DISCARD=new Error('DISCARD'),discard=rt.index.discard;rt.index.discard=()=>{throw DISCARD;};rt.begin();
  assert.throws(()=>rt.reject(),e=>e===DISCARD);assert.equal(rt.stopped,false,'option off: the head order (discard before stop) is kept');
  rt.index.discard=discard;rt.close();
});
