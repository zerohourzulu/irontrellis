// MEM-01 Stage 3A, standing test, gateway level (Coordinator, 18 Nov 2026; Builder's coding agent). Companion of
// core/test/ledger-3a-two-audits.test.mjs: one stage-3A ledger, connected to a gateway command scope as the three commands'
// owner connects it, driven through 16,500 real runtime commits (EntityRuntime.commit and the ledger's commit route, no seam)
// while a gateway buffer is borrowed and released at every commit and the record store's body slabs rotate (2 MiB budget):
// at least two every-8,192-commit backstop audits run and pass, plain and dense. Red at fcab393 with
// OWNER_LEDGER_AUDIT_MISMATCH at the audit (the gate1 refusal at event 16,382).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {dedicatedBuffer} from '../../core/dist/staging-buffer.js';
import {createOrdinaryReplayState} from '../../core/dist/state.js';
import {FORMAT2} from '../../core/dist/s1/foundation.js';
import {installEntityRuntime,entityRuntime} from '../../core/dist/entity-runtime.js';
import {withCommandBufferAccounting,borrowCommandBuffers,connectCommandBuffers} from '../dist/command-buffer-accounting.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-two-audits-'))));
const COMMITS=16_500;
test(`two backstop audits through a gateway-connected stage-3A ledger: ${COMMITS} runtime commits with gateway borrows and rotating body slabs`,()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),s=createOrdinaryReplayState(FORMAT2);
  let audits=0,failure,committed=0;const audit=l.audit.bind(l);l.audit=()=>{audits++;try{return audit();}catch(e){failure??={audit:audits,commit:committed,message:e?.message};throw e;}};
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l);
    installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),bodyBudgetBytes:2*1024*1024,keepMemoryLedgerOpen:true});const rt=entityRuntime(s);l.latchSealEligibility();
    const body='y'.repeat(400);
    for(let i=0;i<COMMITS;i++){const release=borrowCommandBuffers([dedicatedBuffer(64+(i%7))]);rt.begin();rt.store.put('agent','agent:'+i,{id:'agent:'+i,note:body});
      try{rt.commit();}catch(e){assert.fail('commit '+(i+1)+' refused: '+JSON.stringify(failure??{message:e?.message}));}committed++;release();}
    assert.equal(audits,2,'audits at commits 8,192 and 16,384');assert.ok(rt.store.metrics().workFileLiveBytes>0,'the body slabs rotated');
    rt.close();disconnect();return {};});
  l.close();assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});
