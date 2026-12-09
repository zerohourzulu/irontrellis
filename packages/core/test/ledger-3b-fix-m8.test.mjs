// A bounded put charges its native digests and reacquires the lookup for publication. The lookup stays charged while encoding the
// body, so the scopes nest. With the option off they run consecutively. Both modes charge the same text
// peak and must match the bytes, decoded record and root of a store without a ledger.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {canonicalRecordText} from '../src/state-records.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-fix-m8-')));
const record={id:'agent:a',n:1,note:'é😀 one put'};
/** Exactly one put on a fresh store; the ledger's counts are taken right after it, before any read. */
function onePut(ledger){
  const s=new CompactRecordStore({...(ledger?{memoryLedger:ledger}:{}),tempParent:temp()});
  // As the entity runtime registers them (a stage-3A ledger grants shown subviews only of registered stores).
  if(ledger){ledger.registerCounted('storeBodies',()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion,'bodiesInMemory');ledger.registerCounted('storeTables',()=>s.privateTableBuffers(),()=>s.tableBackingVersion,'tables');}
  s.put('agent','agent:a',record);
  const v=ledger?.snapshot();
  const bytes=createHash('sha256');for(const b of s.privateBodyBuffers())bytes.update(b);
  const written={bodies:bytes.digest('hex'),record:s.get('agent','agent:a'),root:s.root(),live:s.metrics().bodiesInMemoryLiveBytes};
  s.close();return {written,counts:v===undefined?undefined:{scopes:v.scratchScopesObserved,deepest:v.maxConcurrentScratchScopes,textPeak:v.textUtf16UpperBoundBytesPeak}};
}
const reference=onePut(undefined).written;
for(const stage3A of [false,true]){
  const deepest=stage3A?2:1,scopes=stage3A?6:2;
  test('one put on a fresh store ('+(stage3A?'stage-3A':'option-off')+'): '+scopes+' scopes observed, depth '+deepest+', the same bytes as without a ledger',()=>{
    const l=new OwnerMemoryLedger({stage3A});const got=onePut(l);l.close();
    assert.deepEqual(got,{counts:{scopes,deepest,textPeak:2*canonicalRecordText(record).length},written:reference});
  });
}
