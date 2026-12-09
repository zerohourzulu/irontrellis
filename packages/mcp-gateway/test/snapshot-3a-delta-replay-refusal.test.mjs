// MEM-01 Stage 3A, blind delta review 3A-02 finding 2 (High; Coordinator RULINGS-10), Builder's coding agent. A replay
// failure whose primary cannot carry attachments (a frozen RecordStoreError, or a thrown undefined) followed by one more
// cleanup fault (the refusal sample) reached the snapshot entry point as an unbranded REPLAY_AND_COMBINED_CLOSE_FAILED
// aggregate, so the public refusal changed class and the private primary extractor returned the aggregate. Now the
// combined owner throws the branded cleanup aggregate: for extensible, frozen and undefined primaries with zero, one and
// two cleanup faults, the public refusal equals the single-fault refusal, the private primary is the original value, and
// nothing is published (no target, no trailer).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {attemptSnapshotCase,packCase} from '../dist/operations.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {CompactRecordStore} from '../../core/dist/s1/compact-record-store.js';
import {RecordStoreError} from '../../core/dist/s1/work-file.js';
import {primaryCleanupFailure} from '../../core/dist/mem-internal/cleanup-error.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-delta-replay-'))));
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  return fixture={root,location:{historyFile:f.local.historyFile,storage:f.config.storage},configFile:f.configFile};
}
const primaryOf=kind=>{if(kind==='undefined')return undefined;const e=new RecordStoreError('WORK_FILE_IO','EIO');if(kind==='frozen')Object.freeze(e);return e;};
/** The first store commit throws the primary; with cleanup >= 1 the refusal sample throws once, with 2 a store close too. */
function snapshotWith(c,kind,cleanup){
  const S=CompactRecordStore.prototype,L=OwnerMemoryLedger.prototype,commit=S.commit,close=S.close,refuse=L.refuse,fault=primaryOf(kind);
  let commits=0,refusals=0,closes=0;
  S.commit=function(...a){if(commits++===0)throw fault;return commit.apply(this,a);};
  L.refuse=function(...a){if(cleanup>=1&&commits>0&&refusals++===0)throw new Error('REFUSAL_SAMPLE');return refuse.apply(this,a);};
  S.close=function(...a){const r=close.apply(this,a);if(cleanup>=2&&commits>0&&closes++===0)throw new Error('STORE_CLOSE');return r;};
  const dir=path.join(temp(),'snap');
  try{return {r:attemptSnapshotCase({...c.location,directory:dir,configFile:c.configFile}),fault,dir,commits};}
  finally{S.commit=commit;S.close=close;L.refuse=refuse;}
}
for(const kind of ['extensible','frozen','undefined'])
test(`delta finding 2, ${kind} primary: one and two cleanup faults keep the single-fault public refusal and the private primary; nothing is published`,async()=>{
  const c=await caseOnce(),alone=snapshotWith(c,kind,0);
  assert.ok(alone.commits>0,'the fault fired');assert.equal(alone.r.ok,false);
  for(const cleanup of [1,2]){
    const x=snapshotWith(c,kind,cleanup);
    assert.equal(x.r.ok,false,cleanup+': no success');
    assert.deepEqual(x.r.diagnostic,alone.r.diagnostic,cleanup+': the public refusal of the single fault');
    assert.equal(primaryCleanupFailure(x.r.error),x.fault,cleanup+': the private primary is the original value');
    assert.equal(fs.existsSync(x.dir),false,cleanup+': refused before the target');
  }
  if(kind!=='undefined')assert.equal(alone.r.diagnostic.reason,'READ_UNAVAILABLE');else assert.equal(alone.r.diagnostic.reason,'OPERATION_UNAVAILABLE');
});
