// MEM-01 Stage 3A, fix H2 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026), gateway owner rows. The reviewer's
// probe: one EIO on a held descriptor stat during facts.identity() after acquisition, then a clean gateway close, recorded
// ELIGIBLE. Now a failure of the Core facts owner's checks, or of the gateway owner's own guard, poisons the shared ledger
// at once and the gateway close records FAILED. Control: an unfaulted owner still closes ELIGIBLE.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {syncBuiltinESMExports} from 'node:module';
import {createLocalDomain,createLocalOwner,openLocalOwner,loadOwnerKeyFile,ownerKeyPathFor,anchorHead,localAnchorLog,anchorsPathFor} from '@ramex-labs/irontrellis';
import {openHistoryStore} from '../../core/dist/store.js';
import {openGatewayCoreFacts} from '../dist/held-core-facts.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-h2-'))));
let tick=1000;const now=()=>++tick;
async function heldHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
function failNextFstat(value){const original=fs.fstatSync;const state={fired:0};
  fs.fstatSync=function(...a){fs.fstatSync=original;syncBuiltinESMExports();state.fired++;throw value;};syncBuiltinESMExports();
  return {state,restore(){fs.fstatSync=original;syncBuiltinESMExports();}};}
const EIO=()=>Object.assign(new Error('one observation failed'),{code:'EIO'});

for(const [name,read] of [['the Core facts identity()',o=>o.facts.identity()],['the gateway guard (companionFile)',o=>o.companionFile('.head')]])
test(`H2 gateway: one EIO on a held descriptor stat in ${name} after acquisition: that error object reaches the caller; the gateway close records FAILED`,async()=>{
  const h=await heldHistory(),o=openGatewayCoreFacts(h,{workParent:temp()},true);assert.equal(o.facts.kind,'FORMAT2');
  const fault=EIO(),arm=failNextFstat(fault);
  try{assert.throws(()=>read(o),e=>e===fault);}finally{arm.restore();}
  assert.equal(arm.state.fired,1);
  o.close();assert.deepEqual({...o.ledger.closeOutcome()},{disposition:'FAILED',errors:[]});
});
test('H2 gateway control: an unfaulted format-2 owner read the same way closes ELIGIBLE',async()=>{
  const h=await heldHistory(),o=openGatewayCoreFacts(h,{workParent:temp()},true);o.facts.identity();o.companionFile('.head');
  o.close();assert.deepEqual({...o.ledger.closeOutcome()},{disposition:'ELIGIBLE',errors:[]});
});
