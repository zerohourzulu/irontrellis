// MEM-01 3B slice-A focused re-check (VERIFY-3B-SLICE-A-01), finding Medium 4 residual: a close whose pool teardown is
// deferred (the close runs inside a scratch scope or a stable frame) records its outcome before the teardown runs. When
// that deferred teardown then fails at the scope or frame exit, the private close record must say so.
// Rows (each on a latched stage-3A ledger, the pool's first close throwing DEFERRED_POOL_CLOSE once):
//  SCRATCH  close() inside a scratch scope. Inside, the record is ELIGIBLE (nothing has failed yet) and a nested scope
//           copies into a dedicated 33-byte store. The scope exit throws DEFERRED_POOL_CLOSE. After it the record is FAILED
//           with that error, and the census truthfully still shows the 16,384-byte slab the failed teardown kept. A scope
//           meanwhile copies into a dedicated store. A later close drains the pool and returns normally, as before: no slab
//           left, the record stays FAILED with the one error.
//  STABLE   the same with close() inside a stable frame (withStableBacking); the frame exit throws the error.
//  CONTROL  the same deferred close whose teardown succeeds at the scope exit stays ELIGIBLE with no error and no slab.
// Red on the parent (c90b4762): after the failed deferred teardown the record still says ELIGIBLE with an empty error
// list (and 16,384 bytes retained), the reviewer's observation in ledger-boundaries.json.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SlabPool} from '../src/slab-pool.ts';

const record=l=>{const o=l.closeOutcome();return {disposition:o.disposition,errors:o.errors.map(e=>e.message),slabBytes:l.slabCensus().slabBytes};};
const outcome=run=>{try{run();return {threw:false};}catch(e){return {threw:e.message};}};
const backing=l=>l.withScratchSlots('',[33],'buffers',([v])=>v.buffer.byteLength);

function deferredClose(where,fail){
  const l=new OwnerMemoryLedger({stage3A:true});l.latchSealEligibility();l.withScratchSlots('',[16],'buffers',()=>{});
  const original=SlabPool.prototype.close;
  if(fail)SlabPool.prototype.close=function(){SlabPool.prototype.close=original;throw Error('DEFERRED_POOL_CLOSE');};
  try{
    let inside,nested;
    const requestClose=()=>{l.close();inside=record(l);nested=backing(l);};
    const exit=outcome(()=>where==='stable'?l.withStableBacking(requestClose):l.withScratchSlots('',[16],'buffers',requestClose));
    const afterExit=record(l),pending=backing(l);
    const later=outcome(()=>l.close());
    return {inside,nested,exit,afterExit,pending,later,afterLater:record(l),next:backing(l)};
  }finally{SlabPool.prototype.close=original;}
}

for(const where of ['scratch','stable'])
test((where==='stable'?'STABLE':'SCRATCH')+': a deferred pool teardown that fails at the '+(where==='stable'?'frame':'scope')+' exit records FAILED with its error; a later close drains the pool',()=>{
  assert.deepEqual(deferredClose(where,true),{
    inside:{disposition:'ELIGIBLE',errors:[],slabBytes:16384},nested:33,
    exit:{threw:'DEFERRED_POOL_CLOSE'},
    afterExit:{disposition:'FAILED',errors:['DEFERRED_POOL_CLOSE'],slabBytes:16384},pending:33,
    later:{threw:false},afterLater:{disposition:'FAILED',errors:['DEFERRED_POOL_CLOSE'],slabBytes:0},next:33});
});

test('CONTROL: a deferred pool teardown that succeeds keeps the close ELIGIBLE with no error',()=>{
  for(const where of ['scratch','stable'])
    assert.deepEqual(deferredClose(where,false),{
      inside:{disposition:'ELIGIBLE',errors:[],slabBytes:16384},nested:33,exit:{threw:false},
      afterExit:{disposition:'ELIGIBLE',errors:[],slabBytes:0},pending:33,
      later:{threw:false},afterLater:{disposition:'ELIGIBLE',errors:[],slabBytes:0},next:33},where);
});
