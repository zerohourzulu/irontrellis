// MEM-01 Stage 3A, fix H5 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). PSEUDOCODE-06 common custody
// ("Never lose the last cleanup duty across a throwing operation. Close every acquired component, including partially
// built constructors."), A2 close (audit, then release rows and accounting, then the final sample) and B1 (the final close
// and end check on the owner after all its active work); A4 acquisition custody; R07/R11. Rows: each acquisition boundary
// the review named (metadata work file, descriptor rows, anchor snapshot, held companion provider) with zero active files
// and backing after unwind; the rows and registrations seen inside the first close audit; an outstanding registered file
// at close; the runtime finalizing its ledger after the owned work-parent removal (also when that removal fails ENOTEMPTY,
// and at a construction failure). Option-off ledgers keep today's order (last row, D7).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {InspectMetadataWork} from '../src/inspect-metadata-work.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {PagedLogicalRows} from '../src/paged-logical-rows.ts';
import {snapshotAnchorChunks} from '../src/history-facts-anchor-stream.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-h5-')));
/** A stage-3A ledger that fails the n-th sample (counting from arm()) whose stack matches. */
class Faulty extends OwnerMemoryLedger{
  plan=undefined;
  constructor(stage3A=true){super(stage3A?{stage3A:true}:{});}
  arm(error,n=1,filter=()=>true){this.plan={error,n,filter};}
  sample(){const p=this.plan;if(p!==undefined&&p.filter(new Error().stack??'')&&--p.n===0){this.plan=undefined;throw p.error;}return super.sample();}
}
const live=l=>({files:l.workFileInputs().activeFileInstances,bytes:l.classifiedBacking().allocatedBytes});

test('H5 metadata work: a failed first sample leaves no active file and no backing (the review: one file and 32,768 bytes)',()=>{
  const l=new Faulty(),OBS=new Error('observation');l.arm(OBS);
  assert.throws(()=>new InspectMetadataWork(temp(),{},l),e=>e===OBS);
  assert.deepEqual(live(l),{files:0,bytes:0});
});
test('H5 descriptor rows: a failed first dependency update of the rows file (inside a source index) leaves no active file',()=>{
  class AtChanged extends OwnerMemoryLedger{n=0;fault=new Error('init-change');registerWorkFile(...a){const real=super.registerWorkFile(...a);if(++this.n!==2)return real;const fault=this.fault;return {...real,changed(){throw fault;}};}}
  const l=new AtChanged({stage3A:true});
  assert.throws(()=>new SourceIntentIndex(temp(),l,()=>{},()=>{},()=>{}),e=>e===l.fault);
  assert.equal(l.workFileInputs().activeFileInstances,0);
  const d=new AtChanged({stage3A:true});d.n=1;
  assert.throws(()=>new PagedLogicalRows(temp(),d),e=>e===d.fault);assert.equal(d.workFileInputs().activeFileInstances,0,'the rows constructor alone');
});
test('H5 anchor snapshot: a failed sample right after its registration (before the cleanup block before the fix) closes its work file',()=>{
  const l=new Faulty(),OBS=new Error('observation');l.arm(OBS,2);
  const source=(consume)=>{consume(Buffer.from('{}\n'));return {bytes:3,sha256:'0'.repeat(64)};};
  assert.throws(()=>snapshotAnchorChunks(source,'anchors',temp(),{},l),e=>e===OBS);
  assert.deepEqual(live(l),{files:0,bytes:0});
});
let tick=1000;const now=()=>++tick;
async function heldHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
test('H5 held companion provider: a failed first sample after its registration releases the captured companion bytes (nothing stays counted)',async()=>{
  const h=await heldHistory(),l=new Faulty(),OBS=new Error('observation'),fd=fs.openSync(h,'r'),afd=fs.openSync(h+'.anchors','r');
  l.arm(OBS,1,stack=>/\n\s+at Faulty\.sample [^\n]*\n\s+at registerCompanions |\n\s+at Faulty\.sample [^\n]*\n\s+at openHeldHistoryFacts /.test(stack));
  try{assert.throws(()=>openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:h+'.anchors'},pin:{bytes:new Uint8Array(fs.readFileSync(h+'.head')),label:h+'.head'}},witness:false},{workParent:temp(),memoryLedger:l}),e=>e===OBS);}
  finally{fs.closeSync(fd);fs.closeSync(afd);}
  assert.equal(l.plan,undefined,'the first sample of the owner threw');
  assert.equal(l.sample().trackedOwnedBackingBytes,0,'the captured companion bytes were released');
  l.close();assert.equal(l.closeOutcome().disposition,'INELIGIBLE');
});
test('H5 close order: the first close audit sees the staged rows and the registered files; they are released after it',()=>{
  class Watch extends OwnerMemoryLedger{seen=[];watching=false;audit(){if(this.watching){this.watching=false;const rows=this.snapshot().stagedRepresentationRows;let files;try{files=this.workFileInputs().activeFileInstances;}catch(e){files=e.message;}this.seen.push({rows,files});}return super.audit();}}
  const l=new Watch({stage3A:true});l.begin();l.trackText('logicalDelta','k','value');const file=l.registerWorkFile(()=>({length:0,opened:false,dependencyLiveBytes:0}));
  l.watching=true;l.close();
  assert.deepEqual(l.seen[0],{rows:1,files:1},'inside the first audit');
  file.closed(0);
});
test('H5 an outstanding registered work file at close is an unresolved duty: a latched ledger closes FAILED (a clean one ELIGIBLE)',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});l.latchSealEligibility();const file=l.registerWorkFile(()=>({length:0,opened:false,dependencyLiveBytes:0}));
  l.close();assert.equal(l.closeOutcome().disposition,'FAILED');file.closed(0);
  const c=new OwnerMemoryLedger({stage3A:true});c.latchSealEligibility();c.registerWorkFile(()=>({length:0,opened:false,dependencyLiveBytes:0})).closed(0);c.close();assert.equal(c.closeOutcome().disposition,'ELIGIBLE');
});
/** A latched standalone runtime with its own work parent; its ledger records whether that parent still existed at its close. */
class AtClose extends OwnerMemoryLedger{parent=undefined;parentAtClose=undefined;close(){if(this.parentAtClose===undefined&&this.parent!==undefined)this.parentAtClose=fs.existsSync(this.parent);return super.close();}}
function standalone(stage3A=true){const l=new AtClose(stage3A?{stage3A:true}:{}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l});const rt=entityRuntime(state);l.parent=rt.workParent;if(stage3A)l.latchSealEligibility();return {l,rt};}
test('H5 runtime close: the ledger is finalized after the owned work-parent removal; healthy: ELIGIBLE',()=>{
  const {l,rt}=standalone();rt.close();
  assert.equal(l.parentAtClose,false,'the parent was removed before the ledger closed');assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});
test('H5 runtime close: the owned work-parent removal fails (ENOTEMPTY): the close throws it and the ledger closes FAILED, never ELIGIBLE first',()=>{
  const {l,rt}=standalone(),stray=path.join(rt.workParent,'stray');fs.writeFileSync(stray,'x');
  try{assert.throws(()=>rt.close(),e=>e?.code==='ENOTEMPTY');}finally{fs.rmSync(stray);fs.rmdirSync(rt.workParent);}
  assert.equal(l.parentAtClose,true);assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('H5 runtime construction failure: the stage-3A ledger is finalized last (after the work-parent removal) and is never eligible',()=>{
  class Late extends AtClose{n=0;registerWorkFile(...a){if(++this.n===3)throw new Error('REGISTRATION');return super.registerWorkFile(...a);}}
  const l=new Late({stage3A:true}),state=createOrdinaryReplayState(FORMAT2);
  const root=temp(),saved=process.env.TMPDIR;process.env.TMPDIR=root;
  try {
    l.close=function(){if(this.parentAtClose===undefined)this.parentAtClose=fs.readdirSync(root).length!==0;return OwnerMemoryLedger.prototype.close.call(this);};
    assert.throws(()=>installEntityRuntime(state,{memoryLedger:l}),e=>e instanceof Error&&e.message==='REGISTRATION');
    assert.equal(l.parentAtClose,false,'the owned parent was removed before the ledger closed');assert.equal(l.closeOutcome().disposition,'INELIGIBLE');
  } finally {if(saved===undefined)delete process.env.TMPDIR;else process.env.TMPDIR=saved;}
});
test('H5 option off (D7): the runtime closes its ledger before removing its work parent, as before',()=>{
  const {l,rt}=standalone(false);rt.close();assert.equal(l.parentAtClose,true);assert.equal(l.closeOutcome().disposition,'UNRECORDED');
});
