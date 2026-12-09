// MEM-01 Stage 3A, standing test (Coordinator, 18 Nov 2026; Builder's coding agent). The gate1 regression control at fcab393
// refused snapshot and inspect with OWNER_LEDGER_AUDIT_MISMATCH at event 16,382: the second backstop audit, which runs every
// 8,192 commits and which no Mac fixture reached. Mechanism: since 3A item 4 (6fb0720) the stage-3A audit compares the
// recorded order of an unchanged counted provider; the record store enumerated its body slabs in eviction order, and once
// every slab is in use #evict moves the reused slab to the end without changing the set or the version.
// This file drives ONE stage-3A ledger through 16,500 real runtime commits (EntityRuntime.commit and the ledger's commit
// route, no seam), so at least two backstop audits run, with the record store's body slabs rotating (a 2 MiB budget), plain
// and dense. It is red at fcab393 with OWNER_LEDGER_AUDIT_MISMATCH at the audit.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-two-audits-')));
export const COMMITS=16_500;
test(`two backstop audits: one stage-3A ledger, ${COMMITS} real runtime commits with rotating body slabs, every audit passes`,()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),s=createOrdinaryReplayState(FORMAT2);
  installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),bodyBudgetBytes:2*1024*1024,keepMemoryLedgerOpen:true});const rt=entityRuntime(s);l.latchSealEligibility();
  let audits=0,failure;const audit=l.audit.bind(l);l.audit=()=>{audits++;try{return audit();}catch(e){failure??={audit:audits,commit:committed,message:e?.message};throw e;}};
  let committed=0;const body='y'.repeat(400);
  for(let i=0;i<COMMITS;i++){rt.begin();rt.store.put('agent','agent:'+i,{id:'agent:'+i,note:body});try{rt.commit();}catch(e){assert.fail('commit '+(i+1)+' refused: '+JSON.stringify(failure??{message:e?.message}));}committed++;}
  assert.equal(audits,2,'audits at commits 8,192 and 16,384');
  const m=rt.store.metrics();assert.equal(m.bodiesInMemory,2*1024*1024,'both body slabs in use');assert.ok(m.workFileLiveBytes>0,'bodies were evicted to the work file (slab rotation)');
  l.audit();rt.close();l.close();assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});
