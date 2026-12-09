// MEM-01 Stage 3A, Coordinator ruling 3 (18 Nov 2026) on the blind review 3A-01's A2 row (Builder's coding agent):
// IndexedEventBacking.discard cleared the staged coverage buffer, then ran fallible reader and file steps, and moved the
// staging counter only at the end. A failure in between left the buffer gone behind an unmoved counter: a counted capture
// then certified a buffer that no longer existed (the audit refused, OWNER_LEDGER_AUDIT_MISMATCH). PSEUDOCODE-06 A2:
// publish the mutation and move the version before any observer can sample. Now, on a stage-3A ledger, both staged
// buffers go and the counter moves first. The option-off order is unchanged (ruling D7; last row).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {encodeLine} from '../src/store.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-fix-staging-')));
const event=i=>({id:'event:staging-'+i,type:'PRINCIPAL_CREATED',timestamp:1,data:{n:i}});
/** One committed event, then a pending one with a staged coverage mark; the staging provider registered as entity-runtime does. */
function staged(stage3A){
  const l=new OwnerMemoryLedger(stage3A?{stage3A:true}:{}),b=new IndexedEventBacking(temp(),()=>{},l);b.bindReplayMetadata();
  if(stage3A)l.registerCounted('eventStaging',()=>b.privateStagingBuffers(),()=>b.stagingVersion.value,'staging');else l.register('eventStaging',()=>b.privateStagingBuffers(),'staging');
  const e0=event(0),h0=encodeLine(FORMAT2,null,e0,0).recordHash;b.append(e0);b.registerHash(h0);b.registerPosition(e0.id,0);b.commit(new Uint8Array(32));
  const e1=event(1);b.append(e1);b.registerHash(encodeLine(FORMAT2,h0,e1,1).recordHash);b.stageCoverageMark(0,1);
  return {l,b,staging:()=>l.classifiedAllocationSamples().current.staging};
}
test('staging counter: a discard whose file step fails still released the staged buffer behind a moved counter; the audit and the next sample agree (no staging left)',()=>{
  const {l,b,staging}=staged(true);l.sample();assert.equal(staging(),512,'the coverage delta (128 x 4 bytes) is staged');
  const FAULT=new Error('DEPENDENCY_UPDATE');b.file.setDependencyLiveBytes=()=>{throw FAULT;};
  assert.throws(()=>b.discard(),e=>e===FAULT);
  assert.doesNotThrow(()=>l.audit(),'the counted record matches the buffers actually shown');
  l.sample();assert.equal(staging(),0);
  assert.deepEqual([...b.privateStagingBuffers()],[]);
});
test('staging counter, option off (D7): the same discard keeps the pre-3A order (the provider is walked every time, so the next sample sees no staging)',()=>{
  const {l,b,staging}=staged(false);l.sample();assert.equal(staging(),512);
  const FAULT=new Error('DEPENDENCY_UPDATE');b.file.setDependencyLiveBytes=()=>{throw FAULT;};
  assert.throws(()=>b.discard(),e=>e===FAULT);l.audit();l.sample();assert.equal(staging(),0);
});
