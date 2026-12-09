// MEM-01 Stage 3A, blind delta review 3A-02 finding 1 (High; Coordinator RULINGS-10), Builder's coding agent. A latched
// (format-2) owner whose valid query failed inside its own work (the output accounting sample of capacity(), the allocation
// report, the read setup) let the error escape without marking the owner failed, so a later clean close recorded
// ELIGIBLE; and an owner whose guard failed answered later queries normally. Now, on a stage-3A ledger, the owner keeps
// its first failure: the caller gets that error object, every later query rethrows it, and the close records FAILED. The
// caller's own bad input stays outside (control).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-delta-owner-')));
let tick=1000;const now=()=>++tick;
async function heldHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
class Setup extends OwnerMemoryLedger{armed;begin(){const a=this.armed;if(a!==undefined){this.armed=undefined;throw a;}return super.begin();}}
function openFacts(h,l){const fd=fs.openSync(h,'r'),afd=fs.openSync(h+'.anchors','r');
  const o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:h+'.anchors'},pin:{bytes:new Uint8Array(fs.readFileSync(h+'.head')),label:h+'.head'}},witness:false},{workParent:temp(),memoryLedger:l});
  return {o,close(){try{o.close();}finally{fs.closeSync(fd);fs.closeSync(afd);}}};}
/** A provider on the shared ledger that throws once inside the named ledger step (production ledger methods unmodified). */
function oneShot(l,frame){const s={fault:new Error('ONE_SHOT_'+frame),armed:false,fired:0};l.register('oneShot',()=>{if(s.armed&&new RegExp('at [^\\n]*'+frame).test(new Error().stack??'')){s.armed=false;s.fired++;throw s.fault;}return [];},'buffers');return s;}
const sites={
  'capacity output accounting':{arm:(l,f)=>{const s=oneShot(l,'observeFactsOutput');s.armed=true;return {fault:s.fault,run:()=>f.o.capacity(),s};}},
  'allocation report':{arm:(l,f)=>{const s=oneShot(l,'classifiedAllocationSamples');s.armed=true;return {fault:s.fault,run:()=>f.o.memory(),s};}},
  'read setup':{arm:l=>{const fault=new Error('READ_SETUP');l.armed=fault;return {fault,run:null};}},
};
for(const [site,def] of Object.entries(sites))
test(`delta finding 1, ${site}: a valid query fails inside the owner: that error, then every later query rethrows it; close records FAILED`,async()=>{
  const h=await heldHistory(),l=new Setup({stage3A:true}),f=openFacts(h,l);f.o.identity();
  const a=def.arm(l,f),run=a.run??(()=>f.o.capacity());
  assert.throws(run,e=>e===a.fault,'the original error object');
  if(a.s)assert.equal(a.s.fired,1);
  assert.throws(()=>f.o.identity(),e=>e===a.fault,'a later query rethrows the first failure');
  assert.throws(()=>f.o.capacity(),e=>e===a.fault);
  f.close();assert.equal(l.closeOutcome().disposition,'OPEN');
  l.close();assert.deepEqual({...l.closeOutcome()},{disposition:'FAILED',errors:[]});l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
for(const [site,def] of Object.entries(sites))
test(`delta finding 1, ${site}, close only: after the failed valid query the close records FAILED, not ELIGIBLE`,async()=>{
  const h=await heldHistory(),l=new Setup({stage3A:true}),f=openFacts(h,l);f.o.identity();
  const a=def.arm(l,f),run=a.run??(()=>f.o.capacity());
  assert.throws(run,e=>e===a.fault);f.close();l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('delta finding 1, guard: after one failed descriptor stat, later identity and capacity rethrow that failure (stopped access); FAILED',async()=>{
  const h=await heldHistory(),l=new OwnerMemoryLedger({stage3A:true}),f=openFacts(h,l),EIO=Object.assign(new Error('one observation failed'),{code:'EIO'});
  const original=fs.fstatSync;fs.fstatSync=function(){fs.fstatSync=original;syncBuiltinESMExports();throw EIO;};syncBuiltinESMExports();
  try{assert.throws(()=>f.o.identity(),e=>e===EIO);}finally{fs.fstatSync=original;syncBuiltinESMExports();}
  assert.throws(()=>f.o.identity(),e=>e===EIO);assert.throws(()=>f.o.capacity(),e=>e===EIO);
  f.close();l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('delta finding 1, control: a caller\'s bad input is not an owner failure: later queries answer and the close records ELIGIBLE',async()=>{
  const h=await heldHistory(),l=new OwnerMemoryLedger({stage3A:true}),f=openFacts(h,l);
  assert.throws(()=>f.o.positions('not positions'),e=>e?.code==='INVALID_INPUT');assert.throws(()=>f.o.admittedCalls({limit:-1}),e=>e?.code==='INVALID_INPUT');
  f.o.identity();f.o.capacity();f.close();l.close();assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});
