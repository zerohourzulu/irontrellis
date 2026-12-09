// MEM-01 Stage 3A, stop-the-line regression (Coordinator, 18 Nov 2026; Builder's coding agent), store level. The gate1
// regression control at fcab393 refused snapshot and inspect with OWNER_LEDGER_AUDIT_MISMATCH at event 16,382, the second
// backstop audit (every 8,192 commits). Cause: the record store's body slabs were enumerated in their eviction order; once
// every slab is in use, #evict reuses the oldest slab and moves it to the end of its Map, a pure reorder that moves no
// counter (the set is unchanged), and since 3A item 4 the stage-3A audit (and the dense comparison) checks the recorded
// order of an unchanged provider. Now the slabs are enumerated in id order. This row drives a store with three rotating
// slabs through 16,500 commits of the ledger's commit route (two backstop audits) and audits after every commit too.
// See also ledger-3a-two-audits.test.mjs (the runtime) and the gateway's ledger-3a-two-audits-gateway.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-audit-route-')));
test('audit route: a record store whose three body slabs rotate passes both backstop audits (16,500 commits) and an explicit audit after every commit',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),s=new CompactRecordStore({memoryLedger:l,bodyBudgetBytes:3*4096,slabBytes:4096,tempParent:temp()});
  l.registerCounted('storeBodies',()=>s.privateBodyBuffers(),()=>s.bodyBackingVersion,'bodiesInMemory');
  let backstops=0;const audit=l.audit.bind(l);l.audit=()=>{backstops++;return audit();};
  for(let i=0;i<16_500;i++){l.begin();s.put('agent','k'+(i%400),{v:'y'.repeat(900)});s.commit();l.commit();if(i<300){backstops--;l.audit();}}
  assert.equal(backstops,2,'the backstop audits at commits 8,192 and 16,384');assert.equal(s.metrics().bodiesInMemory,3*4096,'three slabs in use: eviction rotated them');
  s.close();l.close();assert.equal(l.closeOutcome().disposition,'INELIGIBLE');
});
