// MEM-01 3B slice-A focused re-check (VERIFY-3B-SLICE-A-01), finding Medium 4 residual, second part: the private close
// record had no caller on the publication path (closeOutcome() was read only by tests). The facts owner that snapshot
// (before its trailer), full verify and inspect (before they return) all close now reads it in its terminal close: a
// ledger that closed FAILED refuses the result even when no error reached the command (PSEUDOCODE-06: the
// silent-failure publication gate).
// Rows (a format-2 case; the silent failure: the owner's ledger is poisoned as the format-2 route latches it, and nothing
// is thrown, so every step of the command succeeds):
//  SNAPSHOT  the command refuses READ_UNAVAILABLE (reason OWNER_FAILED) at the incomplete phase; the target has no trailer,
//            so verify refuses it SNAPSHOT_INVALID.
//  VERIFY    a good snapshot, verified with the silent failure: refused READ_UNAVAILABLE (OWNER_FAILED).
//  INSPECT   the operator inspect route with the silent failure: refused READ_UNAVAILABLE (OWNER_FAILED).
//  CONTROL   without the failure all three succeed and every stage-3A ledger closes ELIGIBLE.
// Red on the parent (c90b4762): all three commands publish their result over a FAILED record (snapshot
// PRIVATE_SNAPSHOT_CREATED with a trailer, verify PRIVATE_SNAPSHOT_VERIFIED, inspect a diagnostic).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {attemptSnapshotCase,verifySnapshot,packCase} from '../dist/operations.js';
import {inspectCaseWithOwnedFacts} from '../dist/inspect-owned.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3b-m4-publish-'))));
const L=OwnerMemoryLedger.prototype,latch=L.latchSealEligibility,close=L.close;
/** Runs one command; with silent, the latched ledger is poisoned with nothing thrown. Records each stage-3A ledger's
 * outcome after its first close. */
function command(run,silent){
  const outcomes=[];let poisoned=0;
  L.latchSealEligibility=function(...a){const r=latch.apply(this,a);if(silent&&this.stage3A){this.poison();poisoned++;}return r;};
  L.close=function(...a){const first=this.closeOutcome().disposition==='OPEN';try{return close.apply(this,a);}finally{if(first&&this.stage3A)outcomes.push(this.closeOutcome().disposition);}};
  try{let value,error;try{value=run();}catch(e){error=e;}return {value,error,outcomes,poisoned};}
  finally{L.latchSealEligibility=latch;L.close=close;}
}
const refusal=e=>e===undefined?null:{code:e.code,reason:e.detail?.reason??e.reason};
let shared;
async function caseOnce(){
  if(shared)return shared;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();await packCase(f.configFile);try{f.owner?.close();}catch{/* closed */}
  const location={historyFile:f.local.historyFile,storage:f.config.storage,configFile:f.configFile};
  shared={root,f,location};return shared;
}
const snapshot=(c,name)=>{const directory=path.join(c.root,name);return {directory,r:attemptSnapshotCase({...c.location,directory})};};

test('SNAPSHOT: a silent owner failure publishes no trailer: READ_UNAVAILABLE (OWNER_FAILED), and verify refuses the target',async()=>{
  const c=await caseOnce();let dir;
  const got=command(()=>{const s=snapshot(c,'snap-silent');dir=s.directory;if(!s.r.ok)throw s.r.error;return s.r.value.status;},true);
  let verified;try{verified=verifySnapshot(dir).status;}catch(e){verified=e.code;}
  assert.deepEqual({value:got.value??null,refusal:refusal(got.error),poisoned:got.poisoned>0,outcomes:[...new Set(got.outcomes)],verified},
    {value:null,refusal:{code:'READ_UNAVAILABLE',reason:'OWNER_FAILED'},poisoned:true,outcomes:['FAILED'],verified:'SNAPSHOT_INVALID'});
});

test('VERIFY: a silent owner failure while verifying a good snapshot refuses READ_UNAVAILABLE (OWNER_FAILED)',async()=>{
  const c=await caseOnce(),s=snapshot(c,'snap-good');assert.equal(s.r.ok,true);
  const got=command(()=>verifySnapshot(s.directory).status,true);
  assert.deepEqual({value:got.value??null,refusal:refusal(got.error),poisoned:got.poisoned>0,outcomes:[...new Set(got.outcomes)]},
    {value:null,refusal:{code:'READ_UNAVAILABLE',reason:'OWNER_FAILED'},poisoned:true,outcomes:['FAILED']});
});

test('INSPECT: a silent owner failure refuses the inspection READ_UNAVAILABLE (OWNER_FAILED)',async()=>{
  const c=await caseOnce();
  const got=command(()=>typeof inspectCaseWithOwnedFacts(c.location).eventCount,true);
  assert.deepEqual({value:got.value??null,refusal:refusal(got.error),poisoned:got.poisoned>0,outcomes:[...new Set(got.outcomes)]},
    {value:null,refusal:{code:'READ_UNAVAILABLE',reason:'OWNER_FAILED'},poisoned:true,outcomes:['FAILED']});
});

test('CONTROL: without the failure all three commands publish and every stage-3A ledger closes ELIGIBLE',async()=>{
  const c=await caseOnce();let dir;
  const snap=command(()=>{const s=snapshot(c,'snap-control');dir=s.directory;if(!s.r.ok)throw s.r.error;return s.r.value.status;},false);
  const ver=command(()=>verifySnapshot(dir).status,false);
  const ins=command(()=>typeof inspectCaseWithOwnedFacts(c.location).eventCount,false);
  assert.deepEqual([snap,ver,ins].map(x=>({value:x.value,error:refusal(x.error),outcomes:[...new Set(x.outcomes)]})),
    [{value:'PRIVATE_SNAPSHOT_CREATED',error:null,outcomes:['ELIGIBLE']},{value:'PRIVATE_SNAPSHOT_VERIFIED',error:null,outcomes:['ELIGIBLE']},{value:'number',error:null,outcomes:['ELIGIBLE']}]);
});
