// MEM-01 3B slice-A review, finding Medium 4 (REVIEW-3B-SLICE-A-01): a failing final audit or final sample, or a failing
// pool teardown, must not bypass or lose the slab pool's close.
// Rows:
//  OFF-AUDIT / OFF-SAMPLE  option-off ledger: the final audit (or sample) throws. The close throws that error, as before
//          (a failed audit still skips the sample: the option-off call order), and the pool is closed anyway: no slab
//          left, and a later one-byte scope gets a dedicated one-byte store.
//  3A-POOL  stage-3A ledger: the pool close throws. The close is recorded FAILED with that error; a repeated close rethrows
//          it (never success) and retries the teardown (a second failure attached to the recorded error); once the
//          teardown succeeds no slab is left; scopes in between and after copy into dedicated stores.
//  3A-AUDIT-POOL  the final audit and the pool close both throw: the audit error stays primary with the pool error attached,
//          both recorded in order; a repeated close rethrows the audit error and finishes the teardown.
//  3A-SAMPLE  the final sample throws: recorded, and the pool is closed.
// Red on the parent (M1 commit): OFF-* leave 16,384 bytes of slabs and a later scope uses the pooled slab; 3A-POOL leaves
// the disposition CLOSING with no recorded error and a repeated close returns success; 3A-AUDIT-POOL throws the pool error
// in place of the audit error.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SlabPool} from '../src/slab-pool.ts';

const messages=list=>list===undefined?undefined:list.map(e=>e.message);
function outcome(run){try{run();return {threw:false};}catch(e){return {threw:e.message,cleanup:messages(e.cleanupErrors)};}}
/** The bytes of the store a later one-byte scope is given (1: dedicated; 16,384: a pooled slab). */
const nextStore=l=>l.withScratchSlots('',['x'],'buffers',([v])=>v.buffer.byteLength);

for(const which of ['audit','sample']){
  test('OFF-'+which.toUpperCase()+': a failing final '+which+' on an option-off ledger still closes the pool; the error and call order are kept',()=>{
    const l=new OwnerMemoryLedger(),calls=[];l.withScratchSlots('',['x'],'buffers',()=>{});
    assert.equal(l.slabCensus().slabBytes,16384);
    const audit=l.audit.bind(l),sample=l.sample.bind(l);
    l.audit=()=>{calls.push('audit');if(which==='audit')throw Error('FINAL_audit');return audit();};
    l.sample=()=>{calls.push('sample');if(which==='sample')throw Error('FINAL_sample');return sample();};
    const first=outcome(()=>l.close());
    delete l.audit;delete l.sample;
    const observed={first,calls,slabBytes:l.slabCensus().slabBytes,nextStore:nextStore(l),repeat:outcome(()=>l.close())};
    assert.deepEqual(observed,{first:{threw:'FINAL_'+which,cleanup:undefined},calls:which==='audit'?['audit']:['audit','sample'],
      slabBytes:0,nextStore:1,repeat:{threw:false}});
  });
}

test('3A-POOL: a failing pool close is recorded; a repeated close rethrows it and retries the teardown until it completes',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});l.withScratchSlots('',[16],'buffers',()=>{});
  const original=SlabPool.prototype.close;let n=0;
  SlabPool.prototype.close=function(){throw Error('POOL_CLOSE_'+(++n));};
  let first,outcomeAfter,between,repeat,storeBetween;
  try{
    first=outcome(()=>l.close());outcomeAfter=l.closeOutcome();
    storeBetween=nextStore(l);between=l.slabCensus().slabBytes;
    repeat=outcome(()=>l.close());
  }finally{SlabPool.prototype.close=original;}
  const finalRepeat=outcome(()=>l.close());
  const observed={first,disposition:outcomeAfter.disposition,errors:messages(outcomeAfter.errors),storeBetween,between,repeat,finalRepeat,
    slabBytesAfter:l.slabCensus().slabBytes,nextStore:nextStore(l),recorded:messages(l.closeOutcome().errors),dispositionAfter:l.closeOutcome().disposition};
  assert.deepEqual(observed,{first:{threw:'POOL_CLOSE_1',cleanup:undefined},disposition:'FAILED',errors:['POOL_CLOSE_1'],
    storeBetween:1,between:16384,repeat:{threw:'POOL_CLOSE_1',cleanup:['POOL_CLOSE_2']},finalRepeat:{threw:'POOL_CLOSE_1',cleanup:['POOL_CLOSE_2']},
    slabBytesAfter:0,nextStore:1,recorded:['POOL_CLOSE_1'],dispositionAfter:'FAILED'});
});

test('3A-AUDIT-POOL: the final audit error stays primary with the pool close error attached, both recorded in order',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});l.withScratchSlots('',[16],'buffers',()=>{});
  const original=SlabPool.prototype.close;l.audit=()=>{throw Error('FINAL_AUDIT');};
  SlabPool.prototype.close=function(){throw Error('POOL_CLOSE');};
  let first,rec;
  try{first=outcome(()=>l.close());rec=l.closeOutcome();}finally{SlabPool.prototype.close=original;delete l.audit;}
  const repeat=outcome(()=>l.close());
  assert.deepEqual({first,disposition:rec.disposition,errors:messages(rec.errors),repeat,slabBytes:l.slabCensus().slabBytes,nextStore:nextStore(l)},
    {first:{threw:'FINAL_AUDIT',cleanup:['POOL_CLOSE']},disposition:'FAILED',errors:['FINAL_AUDIT','POOL_CLOSE'],
     repeat:{threw:'FINAL_AUDIT',cleanup:['POOL_CLOSE']},slabBytes:0,nextStore:1});
});

test('3A-SAMPLE: a failing final sample is recorded and the pool is closed',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});l.withScratchSlots('',[16],'buffers',()=>{});
  const sample=l.sample.bind(l);let closing=false;l.sample=()=>{if(closing)throw Error('FINAL_SAMPLE');return sample();};
  closing=true;const first=outcome(()=>l.close());closing=false;delete l.sample;
  assert.deepEqual({first,disposition:l.closeOutcome().disposition,errors:messages(l.closeOutcome().errors),slabBytes:l.slabCensus().slabBytes,nextStore:nextStore(l),repeat:outcome(()=>l.close())},
    {first:{threw:'FINAL_SAMPLE',cleanup:undefined},disposition:'FAILED',errors:['FINAL_SAMPLE'],slabBytes:0,nextStore:1,repeat:{threw:'FINAL_SAMPLE',cleanup:undefined}});
});
