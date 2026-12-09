// MEM-01 3B commit 4 (3B-R02 publication gate, 3B-R03 F2; TESTS-06 B3; RULINGS-07 IMP-1, F2), gateway rows. Builder
// (Claude), 20 Nov 2026. PSEUDOCODE-06 B1 "publish candidate success: if owner eligible require outcome SEALED else
// READ_UNAVAILABLE / WORK_FILE_MISMATCH; snapshot checks after source close and before manifest.finish; verify/inspect
// check after successful closers and before returning". The gate extends requirePublishableOwner (held-core-facts.ts, the
// M4 path: a FAILED record refuses OWNER_FAILED), read in the facts owner's terminal close; operations.ts is unchanged.
// Rows (a format-2 case from fixtures.mjs, as publication-3b-fix-m4; ordinary and invalid cases made with Core's tools):
//  CONTROL      snapshot, verify and inspect publish; every stage-3A ledger closes ELIGIBLE and SEALED after one OPEN
//               and one CLOSE.
//  UNSEALED     the CLOSE seal point is skipped (nothing thrown, no owner failure: the ledger still closes ELIGIBLE):
//               snapshot refuses READ_UNAVAILABLE / WORK_FILE_MISMATCH with no trailer (verify then refuses the target
//               SNAPSHOT_INVALID); verify and inspect refuse the same. Contrast (the parent): all three publish.
//  F2-ORDINARY  an ordinary-format history with an anchor log: all three commands succeed as before; the ledger declines
//               the seal, runs no phase, closes INELIGIBLE and is not eligible. Contrast: a gate that requires SEALED of
//               every stage-3A ledger refuses these (WORK_FILE_MISMATCH).
//  F2-INVALID   a format-2 history with an anchor log refused at k: each command fails with INVALID_HISTORY at k and
//               nothing attached; no seal phase ran.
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
import {createLocalDomain,createLocalOwner,openLocalOwner,loadOwnerKeyFile,ownerKeyPathFor,anchorHead,localAnchorLog,anchorsPathFor,TRELLIS_FORMAT,recordHash} from '@ramex-labs/irontrellis';
import {openHistoryStore} from '../../core/dist/store.js';
import {FORMAT1_TEST_TOOLING} from '../../core/dist/internal-format1.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3b-r02-seal-'))));
const L=OwnerMemoryLedger.prototype,sealPoint=L.sealPoint,close=L.close;
/** Runs one command; skipClose skips the CLOSE seal point (silently). Records each stage-3A ledger's outcome after its
 * first close: disposition, seal and its phase counts. */
function command(run,skipClose=false){
  const outcomes=[];
  L.sealPoint=function(kind,...rest){if(skipClose&&kind==='CLOSE')return;return sealPoint.call(this,kind,...rest);};
  L.close=function(...a){const first=this.closeOutcome().disposition==='OPEN';try{return close.apply(this,a);}finally{if(first&&this.stage3A){const c=typeof this.sealCensus==='function'?this.sealCensus():{phases:{}};outcomes.push({disposition:this.closeOutcome().disposition,...(typeof this.sealOutcome==='function'?this.sealOutcome():{}),phases:{OPEN:c.phases?.OPEN,CLOSE:c.phases?.CLOSE},declined:c.declined});}}};
  try{let value,error;try{value=run();}catch(e){error=e;}return {value,error,outcomes};}
  finally{L.sealPoint=sealPoint;L.close=close;}
}
const refusal=e=>e===undefined?null:{code:e.code,reason:e.detail?.reason??e.reason};
const uniq=xs=>[...new Set(xs.map(x=>JSON.stringify(x)))].map(x=>JSON.parse(x));
let shared;
async function caseOnce(){
  if(shared)return shared;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();await packCase(f.configFile);try{f.owner?.close();}catch{/* closed */}
  shared={root,location:{historyFile:f.local.historyFile,storage:f.config.storage,configFile:f.configFile}};return shared;
}
const snapshot=(c,name)=>{const directory=path.join(c.root,name);return {directory,r:attemptSnapshotCase({...c.location,directory})};};
const snap=(c,name)=>()=>{const s=snapshot(c,name);if(!s.r.ok)throw s.r.error;return s.r.value.status;};
const SEALED={disposition:'ELIGIBLE',eligible:true,seal:'SEALED',phases:{OPEN:1,CLOSE:1},declined:false};

test('CONTROL: snapshot, verify and inspect publish; every stage-3A ledger closes ELIGIBLE and SEALED after one OPEN and one CLOSE',async()=>{
  const c=await caseOnce();
  const s=command(snap(c,'snap-control')),v=command(()=>verifySnapshot(path.join(c.root,'snap-control')).status),i=command(()=>typeof inspectCaseWithOwnedFacts(c.location).eventCount);
  assert.deepEqual([s,v,i].map(x=>({value:x.value,error:refusal(x.error),outcomes:uniq(x.outcomes)})),
    [{value:'PRIVATE_SNAPSHOT_CREATED',error:null,outcomes:[SEALED]},{value:'PRIVATE_SNAPSHOT_VERIFIED',error:null,outcomes:[SEALED]},{value:'number',error:null,outcomes:[SEALED]}]);
});

const UNSEALED={disposition:'ELIGIBLE',eligible:true,seal:'NOT_SEALED',phases:{OPEN:1,CLOSE:0},declined:false};
test('UNSEALED SNAPSHOT: a skipped CLOSE seal point publishes no trailer: READ_UNAVAILABLE (WORK_FILE_MISMATCH); verify refuses the target',async()=>{
  const c=await caseOnce();
  const got=command(snap(c,'snap-unsealed'),true);
  let verified;try{verified=verifySnapshot(path.join(c.root,'snap-unsealed')).status;}catch(e){verified=e.code;}
  assert.deepEqual({value:got.value??null,refusal:refusal(got.error),outcomes:uniq(got.outcomes),verified},
    {value:null,refusal:{code:'READ_UNAVAILABLE',reason:'WORK_FILE_MISMATCH'},outcomes:[UNSEALED],verified:'SNAPSHOT_INVALID'});
});
test('UNSEALED VERIFY: a skipped CLOSE seal point while verifying a good snapshot refuses READ_UNAVAILABLE (WORK_FILE_MISMATCH)',async()=>{
  const c=await caseOnce(),s=snapshot(c,'snap-good');assert.equal(s.r.ok,true);
  const got=command(()=>verifySnapshot(s.directory).status,true);
  assert.deepEqual({value:got.value??null,refusal:refusal(got.error),outcomes:uniq(got.outcomes)},{value:null,refusal:{code:'READ_UNAVAILABLE',reason:'WORK_FILE_MISMATCH'},outcomes:[UNSEALED]});
});
test('UNSEALED INSPECT: a skipped CLOSE seal point refuses the inspection READ_UNAVAILABLE (WORK_FILE_MISMATCH)',async()=>{
  const c=await caseOnce();
  const got=command(()=>typeof inspectCaseWithOwnedFacts(c.location).eventCount,true);
  assert.deepEqual({value:got.value??null,refusal:refusal(got.error),outcomes:uniq(got.outcomes)},{value:null,refusal:{code:'READ_UNAVAILABLE',reason:'WORK_FILE_MISMATCH'},outcomes:[UNSEALED]});
});

let tick=1000;const now=()=>++tick;
async function anchoredCase(ordinary){
  const root=temp(),dir=path.join(root,'case');fs.mkdirSync(dir,{mode:0o700});const historyFile=path.join(dir,'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,...(ordinary?{format:TRELLIS_FORMAT,[FORMAT1_TEST_TOOLING]:true,domain:{protocol:'irontrellis',version:'1',deploymentId:'own-case'}}:{domain:createLocalDomain()})};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key,...(ordinary?{readOnlyFormats:false,[FORMAT1_TEST_TOOLING]:true}:{})});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  const storage=path.join(dir,'storage');fs.mkdirSync(storage,{mode:0o700});
  return {root,historyFile,location:{historyFile,storage}};
}
function invalidAt(historyFile,k){
  const rows=fs.readFileSync(historyFile,'utf8').trim().split('\n').map(l=>JSON.parse(l));
  rows[k].event={...rows[k].event,data:{...rows[k].event.data,bogus:1}};let previous=rows[k-1].recordHash;
  for(let p=k;p<rows.length;p++){rows[p].previousHash=previous;rows[p].recordHash=recordHash(previous,rows[p].event,p);previous=rows[p].recordHash;}
  fs.writeFileSync(historyFile,rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
}
const DECLINED={disposition:'INELIGIBLE',eligible:false,seal:'NOT_SEALED',phases:{OPEN:0,CLOSE:0},declined:true};

test('F2-ORDINARY: an ordinary history with an anchor log: all three commands succeed; the seal is declined, no phase runs, INELIGIBLE',async()=>{
  const c=await anchoredCase(true),events=fs.readFileSync(c.historyFile,'utf8').trim().split('\n').length;
  const dir=path.join(c.root,'snap');
  const s=command(()=>{const r=attemptSnapshotCase({...c.location,directory:dir});if(!r.ok)throw r.error;return {status:r.value.status,anchors:r.value.anchors,pinnedHead:r.value.pinnedHead};});
  const v=command(()=>verifySnapshot(dir).status),i=command(()=>inspectCaseWithOwnedFacts(c.location).eventCount);
  assert.deepEqual([s,v,i].map(x=>({value:x.value,error:refusal(x.error),outcomes:uniq(x.outcomes)})),
    [{value:{status:'PRIVATE_SNAPSHOT_CREATED',anchors:true,pinnedHead:true},error:null,outcomes:[DECLINED]},{value:'PRIVATE_SNAPSHOT_VERIFIED',error:null,outcomes:[DECLINED]},{value:events,error:null,outcomes:[DECLINED]}]);
});

test('F2-INVALID: a format-2 history with an anchor log refused at k: INVALID_HISTORY at k, nothing attached, no seal phase',async()=>{
  const c=await anchoredCase(false),k=3;invalidAt(c.historyFile,k);
  const runs={snapshot:()=>{const r=attemptSnapshotCase({...c.location,directory:path.join(c.root,'snap')});if(!r.ok)throw r.error;return r.value.status;},
    inspect:()=>inspectCaseWithOwnedFacts(c.location).eventCount};
  for(const [name,run] of Object.entries(runs)){
    const got=command(run);
    const inner=got.error?.cause??got.error;
    assert.deepEqual({value:got.value??null,code:got.error?.code,position:got.error?.detail?.position??inner?.detail?.position,attached:Object.hasOwn(got.error??{},'cleanupErrors')||Object.hasOwn(inner??{},'cleanupErrors'),outcomes:uniq(got.outcomes).map(o=>({phases:o.phases,eligible:o.eligible,disposition:o.disposition}))},
      {value:null,code:'INVALID_HISTORY',position:k,attached:false,outcomes:[{phases:{OPEN:0,CLOSE:0},eligible:false,disposition:'INELIGIBLE'}]},name);
  }
});
