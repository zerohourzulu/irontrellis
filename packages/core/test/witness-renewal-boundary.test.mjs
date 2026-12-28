import "../../../scripts/test-runner-only.mjs"; import {EngineError} from '../src/errors.ts';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {renewWitnessRead,isWitnessRenewalFailure,retainWitnessOutcome,priorWitnessOutcome} from '../src/witness-renewal.ts';
const report=(binding='a',checkRequired=true)=>({checkRequired,bound:[{binding}],policy:{requireOnOpen:true,cacheMs:0},witnesses:[]});
test('current witness view and no-witness stores do not start renewal',()=>{
 for(const status of [undefined,report('a',false)]){
  let calls=0;assert.equal(renewWitnessRead({witnessStatus:()=>status,checkWitnesses(){calls++;}}),undefined);assert.equal(calls,0);
 }
});
test('expired gate forces one check and preserves cacheMs',async()=>{
 let status=report(),calls=0;
 const store={witnessStatus:()=>status,async checkWitnesses(options){assert.deepEqual(options,{force:true});calls++;status=report('a',false);}};
 await renewWitnessRead(store);assert.equal(calls,1);assert.equal(status.policy.cacheMs,0);
});
test('one changed-binding restart uses the new requirement',async()=>{
 let status=report(),calls=0;
 const store={witnessStatus:()=>status,async checkWitnesses(){calls++;status=calls===1?report('b'):report('b',false);}};
 await renewWitnessRead(store);assert.equal(calls,2);
});
test('further signed-binding churn is bounded and precisely unavailable',async()=>{
 let status=report(),calls=0;
 const store={witnessStatus:()=>status,async checkWitnesses(){calls++;status=report(String(calls));}};
 await assert.rejects(renewWitnessRead(store),e=>e.code==='WITNESS_UNAVAILABLE'&&e.detail.reason==='NOT_CHECKED'&&isWitnessRenewalFailure(e));assert.equal(calls,2);
});
test('unavailable or invalid answer is retained exactly without a retry',async()=>{
 for(const code of ['WITNESS_UNAVAILABLE','WITNESS_INVALID_RESPONSE','ROLLBACK_DETECTED']){
  const failure=Object.assign(new Error(code),{code,detail:{reason:'UNREACHABLE'}});let calls=0;
  await assert.rejects(renewWitnessRead({witnessStatus:()=>report(),async checkWitnesses(){calls++;throw failure;}}),e=>e===failure&&isWitnessRenewalFailure(e));assert.equal(calls,1);
 }
 assert.equal(isWitnessRenewalFailure({code:'WITNESS_UNAVAILABLE'}),false);
});
test('a still-expired view after renewal does not gain a grace period',async()=>{
 let calls=0;
 await assert.rejects(renewWitnessRead({witnessStatus:()=>report(),async checkWitnesses(){calls++;}}),e=>e.code==='WITNESS_UNAVAILABLE'&&e.detail.reason==='NOT_CHECKED');assert.equal(calls,1);
});

test('prior durable metadata is bounded and only attaches to an owned renewal failure',async()=>{
 const head={hash:'0x'+'ab'.repeat(32),position:42,privateField:'do not expose'};
 const fake={code:'WITNESS_UNAVAILABLE'};retainWitnessOutcome(fake,{recorded:true,head});assert.equal(priorWitnessOutcome(fake),undefined);
 let failure;
 try{await renewWitnessRead({witnessStatus:()=>report(),async checkWitnesses(){throw Object.assign(new Error('down'),{code:'WITNESS_UNAVAILABLE'});}});}catch(e){failure=e;}
 retainWitnessOutcome(failure,{invocation:{recorded:true,head}});
 assert.deepEqual(priorWitnessOutcome(failure),{head:{hash:head.hash,position:42}});
 assert.equal(Object.isFrozen(priorWitnessOutcome(failure).head),true);
});

test('preparatory local integrity failures remain owned by existing complete gates',()=>{
 for(const code of ['INVALID_HISTORY','ROLLBACK_DETECTED','ANCHOR_LOG_UNREADABLE']){
  const failure=new EngineError(code,'injected local integrity alarm');let calls=0;
  assert.equal(renewWitnessRead({witnessStatus(){throw failure;},async checkWitnesses(){calls++;}}),undefined);
  assert.equal(calls,0);assert.equal(isWitnessRenewalFailure(failure),false);
 }
});
test('an initial witness-status failure is branded and preserves owned prior result metadata',async()=>{
 const failure=new EngineError('WITNESS_UNAVAILABLE','current view unavailable',{reason:'NOT_CHECKED'});
 const pending=renewWitnessRead({witnessStatus(){throw failure;},async checkWitnesses(){assert.fail('no invented retry');}});
 await assert.rejects(pending,e=>e===failure&&isWitnessRenewalFailure(e));
 const head={hash:'0x'+'cd'.repeat(32),position:73};retainWitnessOutcome(failure,{recorded:true,head});assert.deepEqual(priorWitnessOutcome(failure),{head});
});
