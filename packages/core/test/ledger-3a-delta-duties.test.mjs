// MEM-01 Stage 3A, blind delta review 3A-02 finding 3 (High, pre-existing; Coordinator RULINGS-10), Builder's coding agent.
// (1) LogicalIndex compaction published its successor and then closed the old rows and the old key file in one sequence: a
// fault at the end of the old rows' close skipped the old file's close (a readable file stayed open), and a thrown
// undefined made compaction return success. (2) The anchor snapshot's work object existed before its first block allocation
// and table setup, outside the cleanup block. (3) A partly built admission fact index (runtime registrations 17/18) left
// its files registered. Now, on a stage-3A ledger, both old components get their own close attempt with a presence bit,
// and each acquisition is under cleanup from creation. Option-off ledgers are unchanged (last row).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {snapshotAnchorChunks} from '../src/history-facts-anchor-stream.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-delta-duties-')));
const files=l=>{const w=l.workFileInputs();return {active:w.activeFileInstances,opened:w.openedFiles};};
/** A latched stage-3A runtime (ledger kept open) with committed keys, so its logical index can compact. */
function runtime(stage3A=true){const l=new OwnerMemoryLedger(stage3A?{stage3A:true}:{}),s=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});const rt=entityRuntime(s);if(stage3A)l.latchSealEligibility();
  for(const k of ['a','b','c']){rt.begin();rt.index.set('ns',k);rt.commit();}rt.begin();rt.index.delete('ns','b');rt.commit();return {l,rt};}
for(const [label,fault] of [['an Error',new Error('OLD_ROWS_CLOSE')],['undefined',undefined]])
test(`delta finding 3, compaction: the old rows' close throws ${label} after the transfer: the old key file is still closed, compaction fails with that value, the owner stops and closes FAILED`,()=>{
  const {l,rt}=runtime(),before=files(l),oldRows=rt.index.rows,oldFile=rt.index.file,close=oldRows.close.bind(oldRows);
  oldRows.close=()=>{close();throw fault;};
  let threw=false,value='unset';try{rt.compactMetadata();}catch(e){threw=true;value=e;}
  assert.equal(threw,true,'compaction does not return success');assert.equal(value,fault,'the old close fault itself');
  assert.notEqual(rt.index.file,oldFile,'the successor was published');
  assert.deepEqual(files(l),before,'the old key file was closed too: no extra active or opened file');
  assert.equal(rt.stopped,true);assert.throws(()=>rt.begin(),e=>e.message==='ENTITY_EVENT_PHASE');
  rt.close();assert.deepEqual(files(l),{active:0,opened:0});l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('delta finding 3, compaction: both old closes fail: the rows error is primary, the file error attached in order',()=>{
  const {l,rt}=runtime(),oldRows=rt.index.rows,oldFile=rt.index.file,cr=oldRows.close.bind(oldRows),cf=oldFile.close.bind(oldFile),R=new Error('OLD_ROWS'),F=new Error('OLD_FILE');
  oldRows.close=()=>{cr();throw R;};oldFile.close=()=>{cf();throw F;};
  assert.throws(()=>rt.compactMetadata(),e=>e===R&&e.cleanupErrors?.[0]===F);rt.close();l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('delta finding 3, anchor snapshot: a failed first block allocation closes the work snapshot (no registered file, no backing)',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),FAULT=new Error('BLOCK_ALLOCATION'),alloc=Buffer.alloc;let fired=0;
  Buffer.alloc=function(size,...rest){if(size===8192&&!fired&&/at snapshotAnchorChunks /.test(new Error().stack??'')){fired++;throw FAULT;}return alloc.call(this,size,...rest);};
  try{assert.throws(()=>snapshotAnchorChunks(consume=>{consume(Buffer.from('{}\n'));return {bytes:3,sha256:'0'.repeat(64)};},'anchors',temp(),{},l),e=>e===FAULT);}
  finally{Buffer.alloc=alloc;}
  assert.equal(fired,1);assert.equal(l.workFileInputs().activeFileInstances,0);assert.equal(l.classifiedBacking().allocatedBytes,0);l.close();
});
class Fault extends OwnerMemoryLedger{n=0;at=0;fault=new Error('REGISTRATION');stack='';registerWorkFile(...a){if(++this.n===this.at){this.stack=new Error().stack??'';throw this.fault;}return super.registerWorkFile(...a);}}
test('delta finding 3, admission fact index: a failed registration while it is being built leaves no registered file',()=>{
  let seen=0;
  for(let at=1;at<40;at++){
    const l=new Fault({stage3A:true});l.at=at;let threw=false;
    try{installEntityRuntime(createOrdinaryReplayState(FORMAT2),{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});}catch(e){threw=true;assert.equal(e,l.fault);}
    if(threw&&/at new AdmissionFactIndex /.test(l.stack)){seen++;assert.equal(l.workFileInputs().activeFileInstances,0,'registration '+at);}
    if(!threw)break;
  }
  assert.ok(seen>=2,'faults inside the admission fact index were exercised ('+seen+')');
});
test('delta finding 3, option off (D7): compaction keeps the pre-3A sequence (a failing old rows close is thrown and skips the old file close)',()=>{
  const {l,rt}=runtime(false),before=files(l),oldRows=rt.index.rows,close=oldRows.close.bind(oldRows),R=new Error('OLD_ROWS_CLOSE');oldRows.close=()=>{close();throw R;};
  assert.throws(()=>rt.compactMetadata(),e=>e===R);assert.deepEqual(files(l),{active:before.active+1,opened:before.opened+1});
});
