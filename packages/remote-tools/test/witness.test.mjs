// The cooperative executor and its recovery on a history whose witness must be asked before it is read (requireOnOpen): the program works on after
// the witness's answer has run out, and without the witness it refuses before anything is admitted or sent. The witness is the core's in-test fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import {openHistoryStore} from '@ramex-labs/irontrellis';
import * as remote from '../index.mjs';
import {startFakeWitness} from '../../core/test/helpers/fake-witness.mjs';
import {setup,code} from './helpers.mjs';

const CACHE_MS=2000,runOut=()=>new Promise(done=>setTimeout(done,CACHE_MS+200));
async function witnessed(t){
  const witness=await startFakeWitness({name:'remote-tools'});t.after(()=>witness.close());
  const s=await setup(t,{sideFileWitness:true});
  await s.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:CACHE_MS});
  const job=n=>({...s.request,operationId:'job:'+n,businessKey:'case:'+n}),effects=()=>s.destination.inspect().effects.length;
  return {s,witness,job,effects,admitted:n=>{const store=openHistoryStore(s.local.historyFile,{inspect:true,witness:false});try{return store.state().intentAdmissions.has('job:'+n);}finally{store.close();}}};
}
const sent=result=>assert.deepEqual([result.execution.invocation?.status,result.serviceReport?.result.state],['SUBMITTED','APPLIED'],JSON.stringify(result.execution));

test('an executor opened before the witness was bound sends its jobs, at once and after the answer has run out',{timeout:60000},async t=>{
  const {s,job,effects}=await witnessed(t);
  sent(await s.executor.run(job(1)));
  await runOut();
  sent(await s.executor.run(job(2)));
  await runOut();
  assert.equal((await s.executor.checkpoint()).result.state,'CHECKPOINTED');
  assert.equal(effects(),2);
});

test('an executor and a recovery opened after the host has asked work on after the answer has run out',{timeout:60000},async t=>{
  const {s,job,effects}=await witnessed(t),options={local:s.local,client:s.client,registry:s.registry};
  const store=openHistoryStore(s.local.historyFile);await store.checkWitnesses();store.close();
  const executor=remote.createCooperativeExecutor({...options,role:'operator',tenure:'shift:1'}),recovery=remote.createCooperativeRecovery(options);
  t.after(()=>{executor.close();recovery.close();});
  for(const n of [1,2]){await runOut();sent(await executor.run(job(n)));await runOut();assert.equal((await recovery.lookup(job(n))).serviceReport.result.state,'APPLIED');}
  assert.equal(effects(),2);
});

test('witness gone: nothing is admitted or sent, and the same job works when it is back',{timeout:60000},async t=>{
  const {s,witness,job,effects,admitted}=await witnessed(t);
  await runOut();witness.down=true;
  await assert.rejects(s.executor.run(job(1)),code('WITNESS_UNAVAILABLE'));
  assert.deepEqual([admitted(1),effects()],[false,0]);
  witness.down=false;
  sent(await s.executor.run(job(1)));
  assert.equal(effects(),1);
});
