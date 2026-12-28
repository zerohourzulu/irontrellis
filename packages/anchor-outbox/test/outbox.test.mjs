import test from 'node:test';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdtempSync,mkdirSync,chmodSync,existsSync,readdirSync,linkSync,realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {canonicalEncode,hashCanonical} from '@ramex-labs/irontrellis';
import {signSyntheticClearance,publicPublisher} from '../../../conformance/anchor-attempt/synthetic-signing-generator.mjs';
import {keccak256,serializeTransaction} from 'viem';
import {openAnchorOutbox,encodeRawStatementCall,decodeClearance,createSingleHttpSender} from '../src/index.ts';
import { tracked } from "./support/tmp.mjs";
import '../src/index.ts'; import {openAnchorOutboxInternalForTests} from '#test-seams'; // CR-A195-01: the fixture is the synthetic test pair (TEST-SEAMS-01: test-only)
const HERE=dirname(fileURLToPath(import.meta.url)),ROOT=resolve(HERE,'../../..');
const f=JSON.parse(readFileSync(resolve(ROOT,'conformance/anchor-attempt/vector.json'),'utf8'));
const history=JSON.parse(readFileSync(resolve(ROOT,f.provenance.history),'utf8')),canonical=v=>Buffer.from(canonicalEncode(v));
const tx={...f.transaction,gas:BigInt(f.transaction.gas),gasPrice:BigInt(f.transaction.gasPrice),value:BigInt(f.transaction.value)};
const directory=()=>{const d=tracked(mkdtempSync(join(realpathSync(tmpdir()),'irontrellis-synthetic-outbox-')));chmodSync(d,0o700);return d;};
const zeroObservation={accountNonce:0,txAtNonce:null,bytesMatchOurs:null,includedStatementDigest:null,l1Level:null,observedAt:0};
function setup(overrides={}) {
 const counts={sign:0,send:0,reconcile:0,nonceRead:0,immutableRead:0};
 const control={halt:false,hook:()=>{},signResult:f.signedTransaction,observed:zeroObservation,
  submit:{status:'UNKNOWN',transactionHash:f.transactionHash,reason:'SYNTHETIC_AMBIGUOUS'},
  reconcile:{status:'PENDING',transactionHash:f.transactionHash,reason:'SYNTHETIC_PENDING'}};
 const d=overrides.directory??directory();
 const options={directory:d,trustRootBytes:canonical(f.trustRoot),adapterIdentity:f.identity.adapterIdentity,feePolicy:'fixed-synthetic-fee; no replacement',
  historySource:()=>history,observeImmutables:async()=>{counts.immutableRead++;return canonical({destination:f.trustRoot.destination,namespaceId:f.trustRoot.namespaceId,publisher:f.trustRoot.manifest.publisher,chainId:f.trustRoot.manifest.chain.id});},
  connector:{encodeStatementCall:encodeRawStatementCall,submitOnce:async()=>{counts.send++;return control.submit;},
   reconcile:async()=>{counts.reconcile++;return control.reconcile;},reconcileClearance:async()=>{counts.nonceRead++;return canonical(control.observed);}},
  signTransaction:async()=>{counts.sign++;return control.signResult;},assertCurrent:()=>{if(control.halt)throw new Error('SYNTHETIC_STOPPED');},
  boundaryHook:p=>control.hook(p),...overrides};
 return {counts,control,options,d,open:()=>openAnchorOutboxInternalForTests(options)};
}
const enqueue=o=>o.enqueueAnchor({statementBytes:canonical(f.statement),attestationBytes:canonical(f.attestation)});
const claim=o=>o.claimAttempt({statementDigest:f.identity.statementDigest,transaction:tx});
const refuse=(fn,code)=>assert.throws(fn,e=>e.code===code),refuseAsync=(fn,code)=>assert.rejects(fn,e=>e.code===code);
function fault(s,target){s.control.hook=p=>{if(p===target){s.control.hook=()=>{};throw new Error('SYNTHETIC_CRASH');}};}
const crashed=e=>e instanceof Error&&e.code===undefined&&e.message==='SYNTHETIC_CRASH';
const signedClearance=signSyntheticClearance;

test('SYNTHETIC fixture independent statement and closed-eight identity hashes',()=>{
 assert.equal(f.scope,'SYNTHETIC_TEST_ONLY');assert.equal(f.dispatchAllowed,false);assert.equal(tx.chainId,31337);
 assert.equal('0x'+createHash('sha256').update(canonical(f.statement)).digest('hex'),f.identity.statementDigest);
 assert.equal('0x'+createHash('sha256').update(canonical(f.identity)).digest('hex'),f.attemptId);
 assert.equal(keccak256(serializeTransaction(tx)),f.identity.unsignedTxDigest);assert.equal(keccak256(f.signedTransaction),f.transactionHash);
 assert.equal(canonical(f.statement).toString('hex'),f.canonicalStatement);
});
test('replay-bound idempotence and real signed custody first-send/no-resend',async()=>{
 const s=setup(),o=await s.open();assert.deepEqual(enqueue(o),enqueue(o));assert.equal(claim(o).attemptId,f.attemptId);
 const result=await o.advanceAttempt(f.attemptId);assert.equal(result.mode,'UNVERIFIED');assert.equal(result.dispatchAllowed,false);
 assert.deepEqual([s.counts.sign,s.counts.send,s.counts.reconcile],[1,1,0]);
 await o.advanceAttempt(f.attemptId);assert.deepEqual([s.counts.sign,s.counts.send,s.counts.reconcile],[1,1,1]);
});
test('closed configuration and T5 failures precede signer/send',async()=>{
 const s=setup({observeImmutables:async()=>canonical(zeroObservation)});await refuseAsync(()=>s.open(),'INVALID_INPUT');
 assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
 let calls=0;const x=setup();Object.defineProperty(x.options,'adapterIdentity',{enumerable:true,get(){calls++;return 'fake';}});
 await refuseAsync(()=>x.open(),'INVALID_INPUT');assert.equal(calls,0);
});
for(const [field,value,code] of [['stateRoot','0x'+'ee'.repeat(32),'ROOT_BINDING_INVALID'],['attestationDigest','0x'+'ee'.repeat(32),'ATTESTATION_BINDING_INVALID'],['head',{...f.statement.head,hash:'0x'+'ee'.repeat(32)},'HEAD_NOT_PREFIX'],
 ['profile',{...f.statement.profile,manifestHash:'0x'+'ee'.repeat(32)},'PROFILE_BINDING_INVALID'],['domain',{...f.statement.domain,deploymentId:'foreign'},'GENESIS_BINDING_INVALID']])
 test('enqueue rejects actual replay substitution '+field,async()=>{
  const s=setup(),o=await s.open();refuse(()=>o.enqueueAnchor({statementBytes:canonical({...f.statement,[field]:value}),attestationBytes:canonical(f.attestation)}),code);
  assert.deepEqual(readdirSync(join(s.d,'jobs')),[]);assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
 });
for(const suffix of ['\n',' ','\r\n'])test('exact statement bytes refuse suffix '+JSON.stringify(suffix),async()=>{
 const s=setup(),o=await s.open();refuse(()=>o.enqueueAnchor({statementBytes:Buffer.concat([canonical(f.statement),Buffer.from(suffix)]),attestationBytes:canonical(f.attestation)}),'INVALID_CANONICAL_BYTES');
});
test('one account claim wins for two independent cores',async()=>{
 const s=setup(),a=await s.open(),b=await s.open();enqueue(a);
 const results=await Promise.allSettled([Promise.resolve().then(()=>claim(a)),Promise.resolve().then(()=>claim(b))]);
 assert.equal(results.filter(r=>r.status==='fulfilled').length,1);assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
for(const label of ['JOB','SEQUENCE_INDEX','PREDECESSOR_INDEX'])for(const side of ['before','after'])
 test('enqueue fault '+side+':'+label+' is completable without callbacks',async()=>{
  const s=setup(),o=await s.open();fault(s,side+':'+label);assert.throws(()=>enqueue(o),crashed);const resumed=await s.open();enqueue(resumed);claim(resumed);
  assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
 });
for(const label of ['ACCOUNT_RESERVATION','NONCE_RESERVATION','ATTEMPT'])for(const side of ['before','after'])
 test('claim fault '+side+':'+label+' recovers exact reservation',async()=>{
  const s=setup(),o=await s.open();enqueue(o);fault(s,side+':'+label);assert.throws(()=>claim(o),crashed);const resumed=await s.open();
  if(label==='ACCOUNT_RESERVATION'&&side==='before')claim(resumed);
  await resumed.advanceAttempt(f.attemptId);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
 });
for(const [label,side,expected] of [
 ['SIGN_STARTED','before',[1,1,0]],['SIGN_STARTED','after',[0,0,0]],
 ['SIGNED','before',[1,0,0]],['SIGNED','after',[1,1,0]],
 ['SUBMISSION_STARTED','before',[1,1,0]],['SUBMISSION_STARTED','after',[1,0,1]],
 ['OBSERVATION','before',[1,1,1]],['OBSERVATION','after',[1,1,1]]
])test('callback ladder fault '+side+':'+label+' exact counts',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);fault(s,side+':'+label);await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);
 const resumed=await s.open();await resumed.advanceAttempt(f.attemptId);assert.deepEqual([s.counts.sign,s.counts.send,s.counts.reconcile],expected);
});
test('stop after SIGN_STARTED fsync prevents signer',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.hook=p=>{if(p==='after:SIGN_STARTED')s.control.halt=true;};
 await assert.rejects(()=>o.advanceAttempt(f.attemptId),e=>e instanceof Error&&e.code===undefined&&e.message==='SYNTHETIC_STOPPED');assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('stop after SUBMISSION_STARTED fsync leaves unknown with zero send',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.hook=p=>{if(p==='after:SUBMISSION_STARTED')s.control.halt=true;};
 assert.equal((await o.advanceAttempt(f.attemptId)).status,'OUTCOME_UNKNOWN');assert.deepEqual([s.counts.sign,s.counts.send],[1,0]);
});
test('substituted signer bytes halt and never sign again',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.signResult=f.signedTransaction.slice(0,-2)+'00';
 await refuseAsync(()=>o.advanceAttempt(f.attemptId),'SIGNER_RESULT_INVALID');await refuseAsync(()=>o.advanceAttempt(f.attemptId),'OUTBOX_HALTED');
 assert.deepEqual([s.counts.sign,s.counts.send],[1,0]);
});
test('single-link custody refusal before send',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);fault(s,'after:SIGNED');await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);
 const path=join(s.d,'jobs',f.identity.statementDigest,'attempt-1.signed.json');linkSync(path,path+'.extra-link');
 await assert.rejects(()=>o.advanceAttempt(f.attemptId),e=>e.code==='STORAGE_UNAVAILABLE'&&/hard links/.test(e.detail));assert.deepEqual([s.counts.sign,s.counts.send],[1,0]);
});
for(const vector of f.clearances)test('clearance primitive real signature '+vector.record.disposition,async()=>{
 const s=setup(),o=await s.open();assert.deepEqual(decodeClearance(canonical(vector.record),o.selectedProfile),vector.record);
 refuse(()=>decodeClearance(canonical({...vector.record,operatorKeyId:'publisher-not-an-operator'}),o.selectedProfile),'CLEARANCE_SIGNATURE_INVALID');
});
test('A169 presence/disposition negatives cannot append',async()=>{
 const s=setup(),o=await s.open(),base=f.clearances[0].record;
 for(const [change,code] of [[{keyExposure:'KNOWN_OWN_USE'},'CLEARANCE_DISPOSITION_INVALID'],[{disposition:'NONCE_FOREIGN_CONSUMED'},'CLEARANCE_DISPOSITION_INVALID'],[{observed:{...base.observed,bytesMatchOurs:false}},'CLEARANCE_OBSERVED_INVALID'],[{extra:true},'INVALID_INPUT']])
  refuse(()=>decodeClearance(canonical({...base,...change}),o.selectedProfile),code);
 const {keyExposure,...omitted}=base;refuse(()=>decodeClearance(canonical(omitted),o.selectedProfile),'INVALID_INPUT');assert.deepEqual(readdirSync(join(s.d,'clearances')),[]);
});
async function uncertainty(s,o){enqueue(o);claim(o);fault(s,'after:SIGN_STARTED');await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);await o.advanceAttempt(f.attemptId);}
test('clearance requires own read agreement; mismatched signed evidence remains appended',async()=>{
 const s=setup(),o=await s.open();await uncertainty(s,o);s.control.observed={...zeroObservation,accountNonce:1,txAtNonce:'0x'+'cc'.repeat(32),bytesMatchOurs:false,l1Level:1};
 assert.equal((await o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)})).status,'CLEARANCE_OBSERVATION_MISMATCH');
 assert.equal(o.status(f.attemptId).status,'HALTED');assert.equal(s.counts.nonceRead,1);
 assert.equal(readdirSync(join(s.d,'clearances',f.identity.chainId,f.identity.publisherAddress)).length,1);
});
test('one-time same-nonce same-statement reclaim',async()=>{
 const s=setup(),o=await s.open();await uncertainty(s,o);
 assert.equal((await o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)})).status,'CLEARED');
 assert.equal(claim(o).identity.statementDigest,f.identity.statementDigest);
 await o.advanceAttempt(f.attemptId);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
});
for(const label of ['CLEARANCE','RECLAIM','TERMINAL','HALT_RESOLVED'])for(const side of ['before','after'])
 test('clearance fault '+side+':'+label+' never automatically calls signer/send',async()=>{
  const s=setup(),o=await s.open();await uncertainty(s,o);fault(s,side+':'+label);await assert.rejects(()=>o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)}),crashed);
  const resumed=await s.open();
  if(side==='after'&&label==='HALT_RESOLVED')assert.equal(resumed.status(f.attemptId).status,'CLEARED_RECLAIM');
  else assert.equal((await resumed.clearHalt({clearanceBytes:canonical(f.clearances[0].record)})).status,'CLEARED');
  assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
 });
test('foreign consumed known-own allows next nonce; compromise stays exposed',async()=>{
 for(const exposure of ['KNOWN_OWN_USE','COMPROMISE_SUSPECTED']){
  const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.submit={status:'CONSUMED_BY_OTHER',transactionHash:f.transactionHash,reason:'SYNTHETIC_FOREIGN'};
  await o.advanceAttempt(f.attemptId);s.control.observed=f.clearances[1].record.observed;
  await o.clearHalt({clearanceBytes:canonical(await signedClearance({...f.clearances[1].record,keyExposure:exposure}))});
  assert.equal(o.status(f.attemptId).status,'FAILED_NONCE_CONSUMED');
  if(exposure==='COMPROMISE_SUSPECTED')refuse(()=>o.claimAttempt({statementDigest:f.identity.statementDigest,transaction:{...tx,nonce:1}}),'PUBLISHER_EXPOSED');
  else assert.equal(o.claimAttempt({statementDigest:f.identity.statementDigest,transaction:{...tx,nonce:1}}).identity.nonce,1);
 }
});
test('conflict survivor supersedes losing local job',async()=>{
 const s=setup(),o=await s.open();enqueue(o);const changed={...f.statement,evidence:{...f.statement.evidence,checkpointEventId:'loser'}};
 refuse(()=>o.enqueueAnchor({statementBytes:canonical(changed),attestationBytes:canonical(f.attestation)}),'OUTBOX_CONFLICT');
 assert.equal((await o.clearHalt({clearanceBytes:canonical(f.clearances[2].record)})).status,'CLEARED');
 refuse(()=>o.claimAttempt({statementDigest:hashCanonical(changed),transaction:{...tx,data:encodeRawStatementCall(canonical(changed))}}),'SUPERSEDED_LOCAL');
 claim(o);assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('real viem retry path uses one fetch for each error',async()=>{
 for(const kind of ['throw','429','503','-32603','-32005','bad-json']){
  let count=0;const fetchFn=async(_url,init)=>{count++;assert.equal(init.redirect,'error');assert.equal(init.credentials,'omit');const request=JSON.parse(init.body);
   assert.equal(request.method,'eth_sendRawTransaction');assert.deepEqual(request.params,[f.signedTransaction]);
   if(kind==='throw')throw new Error('synthetic-network');if(kind==='bad-json')return new Response('bad',{status:200});
   if(['429','503'].includes(kind))return new Response('{}',{status:Number(kind)});
   return new Response(JSON.stringify({jsonrpc:'2.0',id:request.id,error:{code:Number(kind),message:'synthetic'}}),{status:200});};
  const sender=createSingleHttpSender({endpoint:'http://127.0.0.1/',fetchFn});
  assert.equal((await sender.submitOnce({signedTransaction:f.signedTransaction,transactionHash:f.transactionHash})).status,'UNKNOWN');assert.equal(count,1);
 }
});
test('cross-process O_EXCL account claim exactly one winner and zero callbacks',async()=>{
 const {spawn}=await import('node:child_process');const s=setup(),o=await s.open();enqueue(o);
 const worker=resolve(HERE,'claim-worker.mjs'),fixture=resolve(ROOT,'conformance/anchor-attempt/vector.json'),historyPath=resolve(ROOT,f.provenance.history);
 const launch=()=>new Promise((yes,no)=>{let text='';const child=spawn(process.execPath,['--experimental-strip-types',worker,s.d,fixture,historyPath],{stdio:['ignore','pipe','pipe']});
  child.stdout.on('data',x=>text+=x);child.on('error',no);child.on('exit',status=>{if(status!==0)no(Error('WORKER_FAILED'));else yes(JSON.parse(text.trim()));});});
 const results=await Promise.all(Array.from({length:8},launch));assert.equal(results.filter(x=>x.won).length,1);
 assert.equal(results.reduce((n,x)=>n+x.signerCalls+x.sendCalls,0),0);
});
for(const label of ['PROFILE','PROFILE_OBSERVATION'])for(const side of ['before','after'])
 test('profile durable fault '+side+':'+label+' performs no signer/send',async()=>{
 const s=setup();fault(s,side+':'+label);await assert.rejects(()=>s.open(),crashed);await s.open();assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('signed compromise evidence remains monotone after crash before exposure marker',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.submit={status:'CONSUMED_BY_OTHER',transactionHash:f.transactionHash,reason:'SYNTHETIC_FOREIGN'};
 await o.advanceAttempt(f.attemptId);s.control.observed=f.clearances[1].record.observed;
 const c=await signedClearance({...f.clearances[1].record,keyExposure:'COMPROMISE_SUSPECTED'});fault(s,'before:PUBLISHER_EXPOSED');
 await assert.rejects(()=>o.clearHalt({clearanceBytes:canonical(c)}),crashed);const resumed=await s.open();assert.equal(resumed.status(f.attemptId).publisherExposed,true);
 await resumed.clearHalt({clearanceBytes:canonical(await signedClearance({...f.clearances[1].record,keyExposure:'KNOWN_OWN_USE'}))});
 refuse(()=>resumed.claimAttempt({statementDigest:f.identity.statementDigest,transaction:{...tx,nonce:1}}),'PUBLISHER_EXPOSED');
});
test('clearance signature cannot authorize a second reclaim for a nonce',async()=>{
 const s=setup(),o=await s.open();await uncertainty(s,o);await o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)});claim(o);
 fault(s,'after:SIGN_STARTED');await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);await o.advanceAttempt(f.attemptId);
 const second=await signedClearance({...f.clearances[0].record,observed:{...zeroObservation,observedAt:1}});await refuseAsync(()=>o.clearHalt({clearanceBytes:canonical(second)}),'RECLAIM_ALREADY_USED');
 assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('conflict clearance with reserved unsigned loser allows only canonical statement',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);const survivor={...f.statement,evidence:{...f.statement.evidence,checkpointEventId:'survivor'}},survivorDigest=hashCanonical(survivor);
 refuse(()=>o.enqueueAnchor({statementBytes:canonical(survivor),attestationBytes:canonical(f.attestation)}),'OUTBOX_CONFLICT');
 const c=await signedClearance({...f.clearances[2].record,attemptId:f.attemptId,canonicalStatementDigest:survivorDigest});await o.clearHalt({clearanceBytes:canonical(c)});
 refuse(()=>claim(o),'SUPERSEDED_LOCAL');
 const a=o.claimAttempt({statementDigest:survivorDigest,transaction:{...tx,data:encodeRawStatementCall(canonical(survivor))}});assert.equal(a.identity.statementDigest,survivorDigest);
 assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('same-publisher payload/destination migration validates historical terminal generation',async()=>{
 const {deriveNamespace}=await import('@ramex-labs/irontrellis-mcp-gateway');
 const s=setup(),old=await s.open();enqueue(old);claim(old);await old.advanceAttempt(f.attemptId);
 s.control.reconcile={status:'INCLUDED_SUCCESS',transactionHash:f.transactionHash,reason:'SYNTHETIC_INCLUDED'};
 s.control.observed={accountNonce:1,txAtNonce:f.transactionHash,bytesMatchOurs:true,includedStatementDigest:f.identity.statementDigest,l1Level:77,observedAt:0};
 assert.equal((await old.reconcileAttempt(f.attemptId)).status,'INCLUDED_SUCCESS');
 // CR-A195-01: the migrated profile keeps the synthetic test pair's id (its payload and destination change).
 const payload={...f.trustRoot.manifest,supersedes:{namespaceId:f.trustRoot.namespaceId,destination:f.trustRoot.destination,lastStatementDigest:f.identity.statementDigest,lastHead:{hash:f.statement.head.hash,position:f.statement.head.position}}};
 const derived=deriveNamespace(canonical(payload)),root={version:'irontrellis-profile-trust-root/1',manifest:payload,manifestHash:derived.manifestHash,namespaceId:derived.namespaceId,destination:'0x000000000000000000000000000000000000beef'};
 const options={...s.options,trustRootBytes:canonical(root),observeImmutables:async()=>canonical({destination:root.destination,namespaceId:root.namespaceId,publisher:payload.publisher,chainId:payload.chain.id})};
 const next=await openAnchorOutboxInternalForTests(options),st={...f.statement,profile:{id:payload.id,manifestHash:root.manifestHash},chain:{id:payload.chain.id,destination:root.destination}};
 const job=next.enqueueAnchor({statementBytes:canonical(st),attestationBytes:canonical(f.attestation)}),prepared=next.prepareTransaction({statementDigest:job.statementDigest,nonce:1,gas:tx.gas,gasPrice:tx.gasPrice});
 assert.equal(next.claimAttempt({statementDigest:job.statementDigest,transaction:prepared.transaction}).identity.nonce,1);
 assert.equal(next.status(f.attemptId).status,'INCLUDED_SUCCESS');assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
});
test('A167 malformed/mismatched immutable values never configure profile',async()=>{
 for(const field of ['destination','namespaceId','publisher','chainId']){
  const actual={destination:f.trustRoot.destination,namespaceId:f.trustRoot.namespaceId,publisher:f.trustRoot.manifest.publisher,chainId:f.trustRoot.manifest.chain.id};
  const s=setup({observeImmutables:async()=>canonical({...actual,[field]:'wrong'})});await refuseAsync(()=>s.open(),'TRUST_ROOT_INVALID:T5');assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
 }
});
test('configured operator cannot reuse an actual replay owner credential',async()=>{
 const {deriveNamespace}=await import('@ramex-labs/irontrellis-mcp-gateway');
 const key=history[0].data.ownerKeys[0],payload={...f.trustRoot.manifest,operatorKeys:[{keyId:'clashing-history-owner',scheme:'ed25519',credential:key.credential}]};
 const derived=deriveNamespace(canonical(payload)),root={...f.trustRoot,manifest:payload,manifestHash:derived.manifestHash,namespaceId:derived.namespaceId};
 const s=setup({trustRootBytes:canonical(root)});await refuseAsync(()=>s.open(),'OPERATOR_CREDENTIAL_CLASH');assert.equal(s.counts.immutableRead,0);
});
test('async configuration intake keeps original own-data callback/path snapshot',async()=>{
 const other=directory(),s=setup();let replacedCalls=0;
 s.options.observeImmutables=async()=>{
  s.options.directory=other;s.options.historySource=()=>[];s.options.signTransaction=async()=>{replacedCalls++;throw Error('REPLACED');};
  s.options.connector.submitOnce=async()=>{replacedCalls++;throw Error('REPLACED');};
  s.options.trustRootBytes.fill(0);s.options.feePolicy='replaced';
  return canonical({destination:f.trustRoot.destination,namespaceId:f.trustRoot.namespaceId,publisher:f.trustRoot.manifest.publisher,chainId:f.trustRoot.manifest.chain.id});
 };
 const o=await s.open();assert.equal(o.directory,s.d);assert.equal(readdirSync(other).length,0);enqueue(o);claim(o);await o.advanceAttempt(f.attemptId);
 assert.equal(replacedCalls,0);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);assert.equal(o.selectedProfile.feePolicy,'fixed-synthetic-fee; no replacement');
});
for(const side of ['before','after'])test('included terminal fault '+side+' never resends',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);await o.advanceAttempt(f.attemptId);
 s.control.reconcile={status:'INCLUDED_SUCCESS',transactionHash:f.transactionHash,reason:'SYNTHETIC_INCLUDED'};
 s.control.observed={accountNonce:1,txAtNonce:f.transactionHash,bytesMatchOurs:true,includedStatementDigest:f.identity.statementDigest,l1Level:77,observedAt:0};
 fault(s,side+':TERMINAL');await assert.rejects(()=>o.reconcileAttempt(f.attemptId),crashed);const resumed=await s.open();
 assert.equal((await resumed.advanceAttempt(f.attemptId)).status,'INCLUDED_SUCCESS');assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
 assert.equal(s.counts.reconcile,side==='before'?2:1);
});
for(const label of ['SUPERSEDED','SURVIVOR','CONFLICT_REUSE'])for(const side of ['before','after'])
 test('conflict effect fault '+side+':'+label+' recovers without callbacks',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);const survivor={...f.statement,evidence:{...f.statement.evidence,checkpointEventId:'survivor'}},survivorDigest=hashCanonical(survivor);
 refuse(()=>o.enqueueAnchor({statementBytes:canonical(survivor),attestationBytes:canonical(f.attestation)}),'OUTBOX_CONFLICT');
 const c=await signedClearance({...f.clearances[2].record,attemptId:f.attemptId,canonicalStatementDigest:survivorDigest});fault(s,side+':'+label);
 await assert.rejects(()=>o.clearHalt({clearanceBytes:canonical(c)}),crashed);const resumed=await s.open();await resumed.clearHalt({clearanceBytes:canonical(c)});
 resumed.claimAttempt({statementDigest:survivorDigest,transaction:{...tx,data:encodeRawStatementCall(canonical(survivor))}});assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('operator signature is required; publisher and owner signatures refuse',async()=>{
 const s=setup(),o=await s.open(),c=f.clearances[0].record;
 for(const signature of ['0x'+'00'.repeat(65),f.attestation.signature])refuse(()=>decodeClearance(canonical({...c,signature}),o.selectedProfile),'CLEARANCE_SIGNATURE_INVALID');
});
test('same-statement reclaim refuses any gas/fee transaction replacement',async()=>{
 const s=setup(),o=await s.open();await uncertainty(s,o);await o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)});
 refuse(()=>o.claimAttempt({statementDigest:f.identity.statementDigest,transaction:{...tx,gasPrice:2n}}),'RECLAIM_BYTES_INVALID');assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('old signer callback is fenced after same-identity authorized reclaim',async()=>{
 const s=setup();let release,started;const start=new Promise(yes=>started=yes);
 s.options.signTransaction=async()=>{s.counts.sign++;if(s.counts.sign===1){started();return new Promise(yes=>release=yes);}return f.signedTransaction;};
 const o=await s.open();enqueue(o);claim(o);const pending=o.advanceAttempt(f.attemptId);await start;
 await o.advanceAttempt(f.attemptId);await o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)});claim(o);
 await o.advanceAttempt(f.attemptId);release(f.signedTransaction);await refuseAsync(()=>pending,'ATTEMPT_TERMINAL');assert.deepEqual([s.counts.sign,s.counts.send],[2,1]);
});

for(const side of ['before','after'])test('new directory sync fault '+side+' recovers with zero callbacks',async()=>{
 const s=setup();fault(s,side+':DIRECTORY_SYNC');await assert.rejects(()=>s.open(),crashed);await s.open();assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
for(const side of ['before','after'])test('durable foreign observation restores ACCOUNT_HALT after '+side+' crash',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.submit={status:'CONSUMED_BY_OTHER',transactionHash:f.transactionHash,reason:'SYNTHETIC_FOREIGN'};
 fault(s,side+':ACCOUNT_HALT');await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);const resumed=await s.open();
 await refuseAsync(()=>resumed.advanceAttempt(f.attemptId),'OUTBOX_HALTED');
 assert.equal(resumed.status(f.attemptId).accountHalt.haltCode,'CONSUMED_BY_OTHER');assert.deepEqual([s.counts.sign,s.counts.send,s.counts.reconcile],[1,1,0]);
});
for(const side of ['before','after'])test('SIGNING_UNCERTAIN ACCOUNT_HALT fault '+side+' never signs',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);fault(s,'after:SIGN_STARTED');await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);
 fault(s,side+':ACCOUNT_HALT');await assert.rejects(()=>o.advanceAttempt(f.attemptId),crashed);const resumed=await s.open();
 if(side==='after')await refuseAsync(()=>resumed.advanceAttempt(f.attemptId),'OUTBOX_HALTED');else assert.equal((await resumed.advanceAttempt(f.attemptId)).status,'HALTED');
 assert.deepEqual([s.counts.sign,s.counts.send,s.counts.reconcile],[0,0,0]);
});
for(const side of ['before','after'])test('HISTORY_HALT conflict fault '+side+' preserves both candidates and zero callbacks',async()=>{
 const s=setup(),o=await s.open();enqueue(o);const changed={...f.statement,evidence:{...f.statement.evidence,checkpointEventId:'loser'}};
 fault(s,side+':HISTORY_HALT');assert.throws(()=>o.enqueueAnchor({statementBytes:canonical(changed),attestationBytes:canonical(f.attestation)}),crashed);
 // before: no halt was written, so the retry conflicts and halts now; after: the written halt refuses first.
 const resumed=await s.open();refuse(()=>resumed.enqueueAnchor({statementBytes:canonical(changed),attestationBytes:canonical(f.attestation)}),side==='after'?'OUTBOX_HALTED':'OUTBOX_CONFLICT');
 assert.equal(readdirSync(join(s.d,'jobs')).length,2);assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
for(const side of ['before','after'])test('NONCE_RECLAIM fault '+side+' resumes only authorized identical transaction',async()=>{
 const s=setup(),o=await s.open();await uncertainty(s,o);await o.clearHalt({clearanceBytes:canonical(f.clearances[0].record)});
 fault(s,side+':NONCE_RECLAIM');assert.throws(()=>claim(o),crashed);const resumed=await s.open();await resumed.advanceAttempt(f.attemptId);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
});
test('PUBLISHER_EXPOSED after-create crash remains monotone',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);s.control.submit={status:'CONSUMED_BY_OTHER',transactionHash:f.transactionHash,reason:'SYNTHETIC_FOREIGN'};await o.advanceAttempt(f.attemptId);
 s.control.observed=f.clearances[1].record.observed;const c=await signedClearance({...f.clearances[1].record,keyExposure:'COMPROMISE_SUSPECTED'});
 fault(s,'after:PUBLISHER_EXPOSED');await assert.rejects(()=>o.clearHalt({clearanceBytes:canonical(c)}),crashed);const resumed=await s.open();await resumed.clearHalt({clearanceBytes:canonical(c)});
 refuse(()=>resumed.claimAttempt({statementDigest:f.identity.statementDigest,transaction:{...tx,nonce:1}}),'PUBLISHER_EXPOSED');assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
});
// ---------------------------------------------------------------- A-195.2 T6 and CR-A195-01
async function onPair(chainId,profileId){
 const {deriveNamespace}=await import('@ramex-labs/irontrellis-mcp-gateway');
 const manifest={...f.trustRoot.manifest,id:profileId,chain:{id:chainId}},derived=deriveNamespace(canonical(manifest));
 const root={version:'irontrellis-profile-trust-root/1',manifest,manifestHash:derived.manifestHash,namespaceId:derived.namespaceId,destination:f.trustRoot.destination};
 return setup({trustRootBytes:canonical(root),observeImmutables:async()=>{return canonical({destination:root.destination,namespaceId:root.namespaceId,publisher:manifest.publisher,chainId});}});
}
test('A-195.2 T6: the public openAnchorOutbox refuses the synthetic fixture pair before the instance read, and opens a pair of the class table',async()=>{
 const {PRODUCTION_ANCHORING_PROFILE,TEST_ANCHORING_PROFILE}=await import('@ramex-labs/irontrellis');
 const s=setup();await refuseAsync(()=>openAnchorOutbox(s.options),'TRUST_ROOT_INVALID:T6');assert.equal(s.counts.immutableRead,0);
 for(const pair of [PRODUCTION_ANCHORING_PROFILE,TEST_ANCHORING_PROFILE]){const p=await onPair(pair.chainId,pair.profileId);assert.ok(await openAnchorOutbox(p.options),pair.profileId);}
});
test('CR-A195-01: the internal test entry admits only the exact synthetic pair; any other pair outside the table is TRUST_ROOT_INVALID:T6 there too',async()=>{
 const {PRODUCTION_ANCHORING_PROFILE}=await import('@ramex-labs/irontrellis');
 const {SYNTHETIC_TEST_PAIR}=await import('#test-seams');
 assert.deepEqual(SYNTHETIC_TEST_PAIR,{chainId:f.trustRoot.manifest.chain.id,profileId:f.trustRoot.manifest.id});
 for(const [chainId,profileId] of [['eip155:31337','synthetic-other'],['eip155:31337',PRODUCTION_ANCHORING_PROFILE.profileId],['eip155:1','synthetic-local-anchor']]){
  const p=await onPair(chainId,profileId);await refuseAsync(()=>openAnchorOutboxInternalForTests(p.options),'TRUST_ROOT_INVALID:T6');assert.equal(p.counts.immutableRead,0,`${chainId} ${profileId}`);
 }
});
// ---------------------------------------------------------------- a journal's fixed limits never shut its user out
test('opening a journal again stores an equal instance read once',async()=>{
 const s=setup();for(let n=0;n<3;n++)await s.open();
 const dir=join(s.d,'profiles',f.trustRoot.namespaceId,'observations');assert.deepEqual(readdirSync(dir),['0.json']);
});
test('a journal that an earlier release filled with 128 equal instance reads opens, and its attempt goes on',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);const dir=join(s.d,'profiles',f.trustRoot.namespaceId,'observations'),bytes=readFileSync(join(dir,'0.json'));
 for(let n=1;n<128;n++)writeFileSync(join(dir,n+'.json'),bytes,{mode:0o600});
 const resumed=await s.open();await resumed.advanceAttempt(f.attemptId);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
 assert.equal(readdirSync(dir).length,128);assert.deepEqual(readFileSync(join(dir,'127.json')),bytes);
});
async function fullOfPending(s,o){
 enqueue(o);claim(o);await o.advanceAttempt(f.attemptId);await o.reconcileAttempt(f.attemptId);
 const dir=join(s.d,'jobs',f.identity.statementDigest,'attempt-1.observations'),pending=readFileSync(join(dir,'1.json')); // the record that each further PENDING answer writes
 for(let n=2;n<128;n++)writeFileSync(join(dir,n+'.json'),pending,{mode:0o600});
 assert.equal(o.status(f.attemptId).observations.length,128);await refuseAsync(()=>o.reconcileAttempt(f.attemptId),'OBSERVATION_LIMIT');
}
test('an attempt with 128 stored observations still finishes when its transaction is included',async()=>{
 const s=setup(),o=await s.open();await fullOfPending(s,o);
 s.control.reconcile={status:'INCLUDED_SUCCESS',transactionHash:f.transactionHash,reason:'SYNTHETIC_INCLUDED'};
 s.control.observed={accountNonce:1,txAtNonce:f.transactionHash,bytesMatchOurs:true,includedStatementDigest:f.identity.statementDigest,l1Level:1,observedAt:1};
 assert.equal((await o.reconcileAttempt(f.attemptId)).status,'INCLUDED_SUCCESS');assert.equal(o.status(f.attemptId).observations.length,128);
 assert.equal((await s.open()).status(f.attemptId).terminal.nextNonce,1);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
});
for(const [status,haltCode] of [['CONSUMED_BY_OTHER','CONSUMED_BY_OTHER'],['CONFLICT','OUTBOX_CONFLICT']])
 test('an attempt with 128 stored observations still halts on '+status,async()=>{
  const s=setup(),o=await s.open();await fullOfPending(s,o);s.control.reconcile={status,transactionHash:f.transactionHash,reason:'SYNTHETIC_CONTRADICTION'};
  const now=await o.reconcileAttempt(f.attemptId);assert.equal(now.status,'HALTED');assert.equal(now.accountHalt.haltCode,haltCode);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
 });
test('a claim refused because an attempt is open names that attempt',async()=>{
 const s=setup(),o=await s.open();enqueue(o);fault(s,'after:ACCOUNT_RESERVATION');assert.throws(()=>claim(o),crashed);
 const resumed=await s.open();let busy;assert.throws(()=>claim(resumed),e=>{busy=e;return e.code==='ACCOUNT_BUSY';});assert.equal(busy.attemptId,f.attemptId);
 await resumed.advanceAttempt(busy.attemptId);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
});
// ---------------------------------------------------------------- the first send never arrived, or arrived late
const absent={status:'UNKNOWN',transactionHash:f.transactionHash,reason:'EXACT_HASH_ABSENT_NONCE_NOT_MINED'};
const included=s=>{s.control.reconcile={status:'INCLUDED_SUCCESS',transactionHash:f.transactionHash,reason:'SYNTHETIC_INCLUDED'};
 s.control.observed={accountNonce:1,txAtNonce:f.transactionHash,bytesMatchOurs:true,includedStatementDigest:f.identity.statementDigest,l1Level:1,observedAt:1};};
async function brokenSend(){
 const s=setup(),wire=[];s.options.connector.submitOnce=async x=>{s.counts.send++;wire.push(x.signedTransaction);if(wire.length===1)throw new Error('SYNTHETIC_NODE_AWAY');return s.control.submit;};
 s.control.reconcile=absent;const o=await s.open();enqueue(o);claim(o);return {s,o,wire,sent:await o.advanceAttempt(f.attemptId)};
}
test('a send that never arrived: the status names the way out, and resendAttempt sends the same bytes on request only',async()=>{
 const {s,wire,sent}=await brokenSend();assert.equal(sent.status,'OUTCOME_UNKNOWN');assert.match(sent.nextStep,/reconcileAttempt.*resendAttempt/);
 const o=await s.open();await o.advanceAttempt(f.attemptId);await o.reconcileAttempt(f.attemptId);assert.equal(wire.length,1); // never by itself
 assert.equal((await o.resendAttempt(f.attemptId)).status,'OUTCOME_UNKNOWN');assert.deepEqual(wire,[f.signedTransaction,f.signedTransaction]);
 included(s);const done=await o.reconcileAttempt(f.attemptId);assert.equal(done.status,'INCLUDED_SUCCESS');assert.equal(done.nextStep,undefined);
 assert.equal((await o.resendAttempt(f.attemptId)).status,'INCLUDED_SUCCESS');assert.deepEqual([s.counts.sign,s.counts.send],[1,2]);
});
for(const late of ['before','after'])test('the first send arrives late, '+late+' the resend: one transaction, included once',async()=>{
 const {s,o,wire}=await brokenSend(),pool=new Set(),arrive=raw=>pool.add(keccak256(raw)); // a node keeps one transaction per hash
 const submit=s.options.connector.submitOnce;s.options.connector.submitOnce=async x=>{const r=await submit(x);arrive(x.signedTransaction);return r;};
 s.options.connector.reconcile=async()=>pool.has(f.transactionHash)?{...absent,status:'PENDING',reason:'SYNTHETIC_PENDING'}:absent;
 const again=await s.open();if(late==='before')arrive(wire[0]);
 await again.resendAttempt(f.attemptId);if(late==='after')arrive(wire[0]);
 assert.equal(wire.length,late==='before'?1:2);assert.deepEqual([...pool],[f.transactionHash]);
 s.options.connector.reconcile=async()=>s.control.reconcile;included(s);const last=await s.open();
 assert.equal((await last.reconcileAttempt(f.attemptId)).terminal.nextNonce,1);await last.resendAttempt(f.attemptId);assert.equal(s.counts.sign,1);assert.equal(wire.length,late==='before'?1:2);
});
test('resendAttempt sends nothing before the first send, without a clear answer, when stopped, or on a halt',async()=>{
 const fresh=setup(),x=await fresh.open();fresh.control.reconcile=absent;enqueue(x);claim(x);assert.equal((await x.resendAttempt(f.attemptId)).status,'RESERVED');assert.deepEqual([fresh.counts.sign,fresh.counts.send],[0,0]);
 const {s,o,wire}=await brokenSend();
 for(const answer of [{...absent,reason:'READ_OBSERVATION_INCOMPLETE'},{...absent,status:'PENDING'},{...absent,transactionHash:'0x'+'cc'.repeat(32)},null]){s.control.reconcile=answer;assert.equal((await o.resendAttempt(f.attemptId)).status,'OUTCOME_UNKNOWN');}
 s.control.reconcile=absent;s.control.halt=true;await assert.rejects(()=>o.resendAttempt(f.attemptId),e=>e.message==='SYNTHETIC_STOPPED');s.control.halt=false;
 s.control.reconcile={...absent,status:'CONSUMED_BY_OTHER'};assert.equal((await o.resendAttempt(f.attemptId)).status,'HALTED');
 s.control.reconcile=absent;await refuseAsync(()=>o.resendAttempt(f.attemptId),'OUTBOX_HALTED');assert.equal(wire.length,1);
});
test('resendAttempt still works when the store of observations is full',async()=>{
 const {s,o,wire}=await brokenSend(),dir=join(s.d,'jobs',f.identity.statementDigest,'attempt-1.observations');
 await o.reconcileAttempt(f.attemptId);const record=readFileSync(join(dir,'1.json'));for(let n=2;n<128;n++)writeFileSync(join(dir,n+'.json'),record,{mode:0o600});
 await refuseAsync(()=>o.reconcileAttempt(f.attemptId),'OBSERVATION_LIMIT');await o.resendAttempt(f.attemptId);assert.equal(wire.length,2);
 included(s);assert.equal((await o.reconcileAttempt(f.attemptId)).status,'INCLUDED_SUCCESS');
});
test('an open attempt of the old trust root is finished under the old root, and the new root then claims the next nonce',async()=>{
 const {deriveNamespace}=await import('@ramex-labs/irontrellis-mcp-gateway');const {s}=await brokenSend();
 const payload={...f.trustRoot.manifest,supersedes:{namespaceId:f.trustRoot.namespaceId,destination:f.trustRoot.destination,lastStatementDigest:f.identity.statementDigest,lastHead:{hash:f.statement.head.hash,position:f.statement.head.position}}};
 const derived=deriveNamespace(canonical(payload)),root={version:'irontrellis-profile-trust-root/1',manifest:payload,manifestHash:derived.manifestHash,namespaceId:derived.namespaceId,destination:'0x000000000000000000000000000000000000beef'};
 const openNew=()=>openAnchorOutboxInternalForTests({...s.options,trustRootBytes:canonical(root),observeImmutables:async()=>canonical({destination:root.destination,namespaceId:root.namespaceId,publisher:payload.publisher,chainId:payload.chain.id})});
 const next=await openNew(),st={...f.statement,profile:{id:payload.id,manifestHash:root.manifestHash},chain:{id:payload.chain.id,destination:root.destination}};
 const job=next.enqueueAnchor({statementBytes:canonical(st),attestationBytes:canonical(f.attestation)}),prepared=next.prepareTransaction({statementDigest:job.statementDigest,nonce:1,gas:tx.gas,gasPrice:tx.gasPrice});
 const claimNew=o=>o.claimAttempt({statementDigest:job.statementDigest,transaction:prepared.transaction});
 assert.throws(()=>claimNew(next),e=>e.code==='ACCOUNT_BUSY'&&e.attemptId===f.attemptId);
 for(const call of ['advanceAttempt','reconcileAttempt','resendAttempt'])await refuseAsync(()=>next[call](f.attemptId),'ATTEMPT_FENCED');
 const old=await s.open();await old.resendAttempt(f.attemptId);included(s);assert.equal((await old.reconcileAttempt(f.attemptId)).status,'INCLUDED_SUCCESS');
 assert.equal(claimNew(await openNew()).identity.nonce,1);assert.deepEqual([s.counts.sign,s.counts.send],[1,2]);
});
for(const option of ['adapterIdentity','feePolicy'])test('another '+option+' refuses the open, and the old one opens the journal again',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);
 await refuseAsync(()=>openAnchorOutboxInternalForTests({...s.options,[option]:'synthetic-changed'}),'JOURNAL_CONFLICT');assert.equal((await s.open()).status(f.attemptId).status,'RESERVED');
});
// ---------------------------------------------------------------- 4,096 attempts: refused before the limit, never dead after it
const accountOf=s=>join(s.d,'accounts',f.identity.chainId,f.identity.publisherAddress),includedAt=(nonce,hash)=>({accountNonce:nonce+1,txAtNonce:hash,bytesMatchOurs:true,includedStatementDigest:f.identity.statementDigest,l1Level:1,observedAt:1});
/** The account record of attempt n (nonce n-1) as the outbox writes it: of a statement of its own, or of the fixture's. */
function attemptRecord(n,statementDigest=hashCanonical({statement:n},'sha256')){
 const transaction={...tx,nonce:n-1},identity={...f.identity,statementDigest,nonce:n-1,unsignedTxDigest:keccak256(serializeTransaction(transaction))},{data,...rest}=transaction;
 return {version:'irontrellis-anchor-outbox-attempt/1',attemptId:hashCanonical(identity,'sha256'),identity,namespaceId:f.trustRoot.namespaceId,
  transaction:{...rest,gas:String(tx.gas),gasPrice:String(tx.gasPrice),value:String(tx.value),dataChunks:data.slice(2).match(/.{1,4096}/g)},attemptNumber:1,accountGeneration:n};
}
function plant(dir,n,finished=true){
 const r=finished?attemptRecord(n):attemptRecord(n,f.identity.statementDigest);writeFileSync(join(dir,'active-'+n+'.json'),JSON.stringify(r),{mode:0o600});
 if(finished)writeFileSync(join(dir,'terminal-'+n+'.json'),JSON.stringify({version:'irontrellis-anchor-outbox-terminal/1',attemptId:r.attemptId,accountGeneration:n,status:'INCLUDED_SUCCESS',nextNonce:n,reclaimStatementDigest:null,clearanceDigest:null}),{mode:0o600});
 return r.attemptId;
}
async function planted(count,open=false){
 const s=setup(),o=await s.open();enqueue(o);mkdirSync(accountOf(s),{recursive:true,mode:0o700});const ids=[];
 for(let n=1;n<=count;n++)ids.push(plant(accountOf(s),n,!(open&&n===count)));return {s,o,ids};
}
const claimAt=(o,nonce)=>o.claimAttempt({statementDigest:f.identity.statementDigest,transaction:{...tx,nonce}});
/** Really signs, sends (to the counter) and includes one attempt. */
async function finish(s,o,id,nonce){
 const signed=await publicPublisher().signTransaction({...tx,nonce}),hash=keccak256(signed);s.control.signResult=signed;s.control.submit={status:'UNKNOWN',transactionHash:hash,reason:'SYNTHETIC_AMBIGUOUS'};
 await o.advanceAttempt(id);s.control.reconcile={status:'INCLUDED_SUCCESS',transactionHash:hash,reason:'SYNTHETIC_INCLUDED'};s.control.observed=includedAt(nonce,hash);
 assert.equal((await o.reconcileAttempt(id)).status,'INCLUDED_SUCCESS');
}
test('with 4,096 attempts the next claim is refused before it writes, everything still answers, and after archiveFinished claims go on',async()=>{
 const {s,o,ids}=await planted(4096),account=accountOf(s);
 assert.throws(()=>claimAt(o,4096),e=>e.code==='ACCOUNT_ARCHIVE_DUE'&&/4096 attempts.*archiveFinished/.test(e.message));assert.equal(existsSync(join(account,'active-4097.json')),false);assert.deepEqual(readdirSync(join(s.d,'reservations')),[]);
 assert.equal(o.status(ids[4095]).status,'INCLUDED_SUCCESS');assert.equal(o.status(ids[0]).status,'INCLUDED_SUCCESS');
 const files=readdirSync(account).length;assert.deepEqual(o.archiveFinished(),{archived:4095,remaining:1});
 assert.deepEqual(readdirSync(account).sort(),['active-4096.json','archive','terminal-4096.json']);assert.equal(readdirSync(join(account,'archive')).length,files-2);
 const resumed=await s.open(),next=claimAt(resumed,4096);assert.equal(resumed.status(next.attemptId).status,'RESERVED');
 await finish(s,resumed,next.attemptId,4096);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);
 assert.equal(resumed.status(ids[0]).status,'INCLUDED_SUCCESS');assert.deepEqual((await s.open()).archiveFinished(),{archived:1,remaining:1});
});
test('a journal that an earlier release took to an open attempt 4,097 finishes it, and archiving never moves it',async()=>{
 const {s,o,ids}=await planted(4097,true),open=ids[4096];
 assert.equal(o.status(open).status,'RESERVED');assert.deepEqual(o.archiveFinished(),{archived:4096,remaining:1});assert.equal(existsSync(join(accountOf(s),'active-4097.json')),true);
 await finish(s,o,open,4096);assert.deepEqual([s.counts.sign,s.counts.send],[1,1]);assert.equal(claimAt(o,4097).identity.nonce,4097);
});
test('an archived attempt is never signed or sent again, and its nonce is never claimed again',async()=>{
 const s=setup(),o=await s.open();enqueue(o);claim(o);await finish(s,o,f.attemptId,0);const second=claimAt(o,1);await finish(s,o,second.attemptId,1);
 assert.deepEqual(o.archiveFinished(),{archived:1,remaining:1});assert.deepEqual([s.counts.sign,s.counts.send],[2,2]);
 for(const each of [o,await s.open()]){
  assert.equal(each.status(f.attemptId).status,'INCLUDED_SUCCESS');await refuseAsync(()=>each.advanceAttempt(f.attemptId),'ATTEMPT_FENCED');await refuseAsync(()=>each.reconcileAttempt(f.attemptId),'ATTEMPT_FENCED');await refuseAsync(()=>each.resendAttempt(f.attemptId),'ATTEMPT_FENCED');
  refuse(()=>claimAt(each,0),'NONCE_BINDING_INVALID');
 }
 // Even a latest record that names the used nonce again does not free it: the reservation of a nonce is never archived.
 const path=join(accountOf(s),'terminal-2.json');writeFileSync(path,JSON.stringify({...JSON.parse(readFileSync(path,'utf8')),nextNonce:0}));refuse(()=>claimAt(o,0),'NONCE_ALREADY_RESERVED');
 assert.deepEqual([s.counts.sign,s.counts.send],[2,2]);
});
test('a stop at any point of archiveFinished leaves a whole journal, and a repeat moves the rest',async()=>{
 for(let stop=0;stop<12;stop++){
  const {s,o,ids}=await planted(4,true);let point=0;s.control.hook=p=>{if(p.endsWith(':ARCHIVE')&&point++===stop)throw new Error('SYNTHETIC_CRASH');};
  assert.throws(()=>o.archiveFinished(),crashed);s.control.hook=()=>{};const resumed=await s.open();
  for(const id of ids.slice(0,3))assert.equal(resumed.status(id).status,'INCLUDED_SUCCESS',String(stop));
  assert.equal(resumed.status(ids[3]).status,'RESERVED');refuse(()=>claimAt(resumed,4),'ACCOUNT_BUSY');
  assert.equal(resumed.archiveFinished().remaining,1);assert.deepEqual(readdirSync(accountOf(s)).sort(),['active-4.json','archive']);assert.equal(readdirSync(join(accountOf(s),'archive')).length,6);
  assert.equal(resumed.status(ids[0]).status,'INCLUDED_SUCCESS');
 }
});
test('a claim that slept while another process claimed, finished and archived its number loses',async()=>{
 const {s,o}=await planted(1),other=await s.open(),account=accountOf(s);
 s.control.hook=p=>{if(p!=='before:ACCOUNT_RESERVATION')return;s.control.hook=()=>{};plant(account,2);plant(account,3,false);assert.equal(other.archiveFinished().archived,2);};
 refuse(()=>claimAt(o,1),'ACCOUNT_BUSY');assert.deepEqual(readdirSync(join(s.d,'reservations')),[]);
 assert.equal(o.status(attemptRecord(2).attemptId).status,'INCLUDED_SUCCESS');assert.equal(o.status(attemptRecord(3,f.identity.statementDigest).attemptId).status,'RESERVED');assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('a statement with 4,096 attempts refuses a further one before the account is taken',async()=>{
 const s=setup(),o=await s.open();enqueue(o);const dir=join(s.d,'jobs',f.identity.statementDigest);for(let n=1;n<=4096;n++)writeFileSync(join(dir,'attempt-'+n+'.json'),'{}',{mode:0o600});
 refuse(()=>claim(o),'JOB_ATTEMPT_LIMIT');assert.equal(existsSync(join(accountOf(s),'active-1.json')),false);
});
test('one signed clearance, asked again until the node agrees, is kept once and still clears the halt',async()=>{
 const s=setup(),o=await s.open();await uncertainty(s,o);const bytes=canonical(f.clearances[0].record);s.control.observed={...zeroObservation,accountNonce:1,txAtNonce:'0x'+'cc'.repeat(32),bytesMatchOurs:false,l1Level:1};
 for(let n=0;n<129;n++)assert.equal((await o.clearHalt({clearanceBytes:bytes})).status,'CLEARANCE_OBSERVATION_MISMATCH');
 s.control.observed=zeroObservation;assert.equal((await o.clearHalt({clearanceBytes:bytes})).status,'CLEARED');
 assert.equal(readdirSync(join(s.d,'clearances',f.identity.chainId,f.identity.publisherAddress)).length,1);assert.deepEqual([s.counts.sign,s.counts.send],[0,0]);
});
test('an account ends at 65,536 attempts: the last is accepted, the next refused before it writes, and a new publisher goes on in the same directory',async t=>{
 const {deriveNamespace}=await import('@ramex-labs/irontrellis-mcp-gateway'),{s,o}=await planted(0),account=accountOf(s),archive=join(account,'archive');mkdirSync(archive,{mode:0o700});
 // Only the names of archived records are read here, so 65,534 of them are answered without files.
 const names=Array.from({length:65534},(_,n)=>'active-'+(n+1)+'.json'),real=fs.readdirSync;fs.readdirSync=(dir,...rest)=>dir===archive?names:real(dir,...rest);syncBuiltinESMExports();t.after(()=>{fs.readdirSync=real;syncBuiltinESMExports();});
 plant(account,65535);const last=claimAt(o,65535);await finish(s,o,last.attemptId,65535);assert.equal(o.status(last.attemptId).status,'INCLUDED_SUCCESS');
 const before=readdirSync(account).sort();assert.throws(()=>claimAt(o,65536),e=>e.code==='ACCOUNT_ATTEMPT_LIMIT'&&/65536 attempts.*another publisher/.test(e.message));
 assert.deepEqual(readdirSync(account).sort(),before);assert.equal(o.status(last.attemptId).status,'INCLUDED_SUCCESS');
 const publisher='0x00000000000000000000000000000000000b0b01',payload={...f.trustRoot.manifest,publisher,supersedes:{namespaceId:f.trustRoot.namespaceId,destination:f.trustRoot.destination,lastStatementDigest:f.identity.statementDigest,lastHead:{hash:f.statement.head.hash,position:f.statement.head.position}}};
 const derived=deriveNamespace(canonical(payload)),root={version:'irontrellis-profile-trust-root/1',manifest:payload,manifestHash:derived.manifestHash,namespaceId:derived.namespaceId,destination:'0x000000000000000000000000000000000000beef'};
 const openNew=d=>openAnchorOutboxInternalForTests({...s.options,directory:d,trustRootBytes:canonical(root),observeImmutables:async()=>canonical({destination:root.destination,namespaceId:root.namespaceId,publisher,chainId:payload.chain.id})});
 const first={statementBytes:canonical({...f.statement,profile:{id:payload.id,manifestHash:root.manifestHash},chain:{id:payload.chain.id,destination:root.destination}}),attestationBytes:canonical(f.attestation)};
 const elsewhere=await openNew(directory());refuse(()=>elsewhere.enqueueAnchor(first),'ENOENT'); // the new root needs the old journal's records
 const next=await openNew(s.d),job=next.enqueueAnchor(first),transaction=next.prepareTransaction({statementDigest:job.statementDigest,nonce:0,gas:tx.gas,gasPrice:tx.gasPrice}).transaction;
 assert.equal(next.status(next.claimAttempt({statementDigest:job.statementDigest,transaction}).attemptId).status,'RESERVED');
});
