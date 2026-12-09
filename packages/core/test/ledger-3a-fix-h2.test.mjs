// MEM-01 Stage 3A, fix H2 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). DESIGN-06 publication, 3A note
// R03, R11, R12, Fable F2, Sec IMP-1 (3A part); PSEUDOCODE-06 B1 ("Every existing assignment that stops the runtime ... marks
// its eligible registry failed"). A latched (format-2) owner whose own held read, successor build, old-store close or
// commit failed recorded ELIGIBLE at its later clean close. Now the first owner failure poisons the shared ledger, so the
// close records FAILED; an independent outer-command failure (a caller's bad input) still closes a healthy owner ELIGIBLE.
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
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-h2-')));
const disposition=l=>l.closeOutcome().disposition;
let tick=1000;const now=()=>++tick;
async function heldHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
/** Format-2 facts over a shared stage-3A ledger; the borrowed descriptors close after the facts. */
function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),memoryLedger:ledger});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}
/** The next fs.fstatSync call throws value once. */
function failNextFstat(value){const original=fs.fstatSync;const state={fired:0};
  fs.fstatSync=function(...a){fs.fstatSync=original;syncBuiltinESMExports();state.fired++;throw value;};syncBuiltinESMExports();
  return {state,restore(){fs.fstatSync=original;syncBuiltinESMExports();}};}
/** A latched stage-3A runtime with one evidence backing (the shared-ledger owner the format-2 route builds). */
class Fault extends OwnerMemoryLedger{fault=undefined;registerWorkFile(...a){if(this.fault!==undefined){const e=this.fault;this.fault=undefined;throw e;}return super.registerWorkFile(...a);}}
function latchedRuntime(){
  const ledger=new Fault({stage3A:true}),state=createOrdinaryReplayState(FORMAT2);
  installEntityRuntime(state,{memoryLedger:ledger,tempParent:temp()});
  const rt=entityRuntime(state);ledger.latchSealEligibility();rt.createEvidencePositionBacking();return {ledger,rt};
}

test('H2 held read: one EIO on the held descriptor stat during identity() after acquisition: the caller gets that error object; the shared ledger then closes FAILED, not ELIGIBLE',async()=>{
  const h=await heldHistory(),l=new OwnerMemoryLedger({stage3A:true}),f=openFacts(h,l);
  assert.equal(f.o.kind,'FORMAT2');
  const EIO=Object.assign(new Error('one observation failed'),{code:'EIO'}),arm=failNextFstat(EIO);
  try{assert.throws(()=>f.o.identity(),e=>e===EIO);}finally{arm.restore();}
  assert.equal(arm.state.fired,1);
  f.close();assert.equal(disposition(l),'OPEN','the facts owner dropped only its lease');
  l.close();assert.equal(disposition(l),'FAILED');assert.deepEqual(l.closeOutcome().errors,[]);
});
test('H2 successor build: a failed evidence successor allocation on a latched runtime stops it and its ledger closes FAILED',()=>{
  const {ledger,rt}=latchedRuntime(),REGISTRATION=new Error('REGISTRATION');ledger.fault=REGISTRATION;
  assert.throws(()=>rt.createEvidencePositionBacking(),e=>e===REGISTRATION);
  assert.equal(rt.stopped,true);rt.close();
  assert.equal(disposition(ledger),'FAILED');
});
test('H2 old close: a failed close of the replaced evidence backing on a latched runtime stops it and its ledger closes FAILED',()=>{
  const {ledger,rt}=latchedRuntime(),old=rt.evidencePositions,OLD_CLOSE=new Error('OLD_CLOSE'),close=old.close.bind(old);
  old.close=()=>{close();throw OLD_CLOSE;};
  assert.throws(()=>rt.createEvidencePositionBacking(),e=>e===OLD_CLOSE);
  assert.equal(rt.stopped,true);assert.notEqual(rt.evidencePositions,old);rt.close();
  assert.equal(disposition(ledger),'FAILED');
});
test('H2 commit: a failed commit on a latched runtime (the commit catch stops it) closes its ledger FAILED',()=>{
  const {ledger,rt}=latchedRuntime(),COMMIT=new Error('COMMIT_FAULT');rt.store.commit=()=>{throw COMMIT;};
  rt.begin();assert.throws(()=>rt.commit(),e=>e===COMMIT);
  assert.equal(rt.stopped,true);rt.close();
  assert.equal(disposition(ledger),'FAILED');
});
test('H2 control: an independent outer-command failure (the caller\'s bad positions input) leaves a healthy latched owner ELIGIBLE',async()=>{
  const h=await heldHistory(),l=new OwnerMemoryLedger({stage3A:true}),f=openFacts(h,l);
  assert.throws(()=>f.o.positions('not positions'),e=>e?.code==='INVALID_INPUT');
  f.o.identity();f.close();l.close();assert.equal(disposition(l),'ELIGIBLE');
  const {ledger,rt}=latchedRuntime();rt.close();assert.equal(disposition(ledger),'ELIGIBLE','a healthy latched runtime closes ELIGIBLE');
});
test('H2 option off (D7): a stopped runtime on an option-off ledger is unchanged (UNRECORDED; nothing recorded)',()=>{
  const ledger=new OwnerMemoryLedger(),state=createOrdinaryReplayState(FORMAT2);
  installEntityRuntime(state,{memoryLedger:ledger,tempParent:temp()});const rt=entityRuntime(state);rt.stopped=true;rt.close();
  assert.equal(disposition(ledger),'UNRECORDED');
});
