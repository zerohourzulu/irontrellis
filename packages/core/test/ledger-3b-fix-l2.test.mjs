// MEM-01 3B slice-A review, finding Low 2 (REVIEW-3B-SLICE-A-01): in the checked build a stage-3A scratch scope must refuse
// a raw slot view kept from an earlier scope, even when its slab (reused, same offset) is live and granted now.
// Rows:
//  STALE  the slab stays registered; a later scope reacquires the same slot; a nested scope shows the view kept from the
//         first: refused with OWNER_LEDGER_STALE_SLOT before its operation runs (the new value is never observed). The
//         current scope's own view, and the outer scope itself, are unaffected.
//  LIVE   control: the current slot's view shown again by a nested scope is accepted.
// Red on the parent (L1 commit): the nested scope accepts the old view and its operation reads the new slot's bytes.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';

test('STALE: a kept slot view from an earlier scope is refused although its reused slab is live',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});let old;
  l.withScratchSlots('',['one'],'buffers',([v])=>{old=v;});
  let observed;
  const outer=l.withScratchSlots('',['two'],'buffers',([v])=>{
    let sawNewValue=false,refused=null;
    try{l.withScratch('',[old],()=>{sawNewValue=old.toString()==='two';},'buffers');}catch(e){refused=e.message;}
    observed={sameStore:v.buffer===old.buffer,sameOffset:v.byteOffset===old.byteOffset,slabs:l.slabCensus().slabs,refused,sawNewValue};
    return v.toString();
  });
  l.close();
  assert.deepEqual({observed,outer},{observed:{sameStore:true,sameOffset:true,slabs:1,refused:'OWNER_LEDGER_STALE_SLOT',sawNewValue:false},outer:'two'});
});

test('LIVE: the current slot view shown again by a nested scope is accepted',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  const got=l.withScratchSlots('',['abc'],'staging',([v])=>l.withScratch('',[v],()=>v.toString(),'staging'));
  l.close();
  assert.equal(got,'abc');
});
