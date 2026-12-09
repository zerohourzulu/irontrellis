// MEM-01 Stage 3A, blind delta review 3A-02 finding 9 (Medium; Coordinator RULINGS-10), Builder's coding agent: the partial
// commit through a signed command. During the snapshot command's replay of a signed, packed case, the second committed
// logical insert of a commit fails after the first one was applied. The command must refuse with that first error (the
// private primary, the existing public refusal), publish nothing (no target directory, so no trailer) and close the
// command's stage-3A ledger without an eligible disposition (the replay failed before the format-2 route was latched).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {attemptSnapshotCase,packCase} from '../dist/operations.js';
import {snapshotFailureDiagnostic} from '../dist/snapshot-public-error.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {SelectorIndex} from '../../core/dist/selector-index.js';
import {primaryCleanupFailure} from '../../core/dist/mem-internal/cleanup-error.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-delta-partial-'))));
test('delta finding 9: a partial commit during the snapshot command\'s replay: the first error, the existing public refusal, nothing published, never ELIGIBLE',async()=>{
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const I=SelectorIndex.prototype,insert=I.insert,L=OwnerMemoryLedger.prototype,close=L.close,FAULT=new Error('PARTIAL_COMMIT');let committedInserts=0;const outcomes=[];
  I.insert=function(...a){if(/at LogicalIndex\.putCommitted /.test(new Error().stack??'')&&++committedInserts===2)throw FAULT;return insert.apply(this,a);};
  L.close=function(...a){const first=this.closeOutcome().disposition==='OPEN';try{return close.apply(this,a);}finally{if(first&&this.stage3A)outcomes.push(this.closeOutcome().disposition);}};
  const dir=path.join(root,'snap');let r;
  try{r=attemptSnapshotCase({historyFile:f.local.historyFile,storage:f.config.storage,directory:dir,configFile:f.configFile});}finally{I.insert=insert;L.close=close;}
  assert.ok(committedInserts>=2,'the second committed insert failed');
  assert.equal(r.ok,false,'no success');assert.equal(primaryCleanupFailure(r.error),FAULT,'the first error is the primary');
  assert.deepEqual(r.diagnostic,snapshotFailureDiagnostic(FAULT,'BEFORE_TARGET'),'the existing public refusal of that error');
  assert.equal(fs.existsSync(dir),false,'no target, so no trailer');
  assert.ok(outcomes.length>=1&&!outcomes.includes('ELIGIBLE'),'never ELIGIBLE: '+outcomes.join(','));assert.deepEqual([...new Set(outcomes)],['INELIGIBLE']);
});
