import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import crypto,{createHash} from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import * as remote from '../index.mjs';
import {protectedEvidenceProfile} from '../protected-evidence.mjs';
import {encodeTransport,decodeTransport,canonicalDigest} from '../wire.mjs';
import {setup,prepared,code} from './helpers.mjs';
import {tracked} from './support/tmp.mjs';

const pem=(key,type)=>key.export({type,format:'pem'});
/** The destination in a program of its own, as an application runs it. */
async function start(t,s,evidence){
  const child=fork(new URL('./crash-worker.mjs',import.meta.url),{stdio:['ignore','ignore','inherit','ipc']});t.after(()=>child.kill('SIGKILL'));
  const reply=once(child,'message');
  child.send({registry:{serviceId:s.serviceId,account:s.registry.account,tools:s.registry.tools},options:{directory:s.directory,domain:s.local.domain,historyId:s.historyId,
    headAuthenticationPolicy:'COORDINATOR_AUTHENTICATED',serviceId:s.serviceId,coordinatorPublicKey:pem(s.coordinator.publicKey,'spki'),servicePrivateKey:pem(s.provider.privateKey,'pkcs8'),...(evidence?{evidence}:{})}});
  const [message]=await reply;assert.equal(message.error,undefined);
  return {url:message.url,async stop(){const exit=once(child,'exit');child.send('close');assert.equal((await exit)[0],0);}};
}
/** A host with the client's default settings, unless options say otherwise. */
const host=(s,url,options={})=>remote.createCooperativeExecutor({local:s.local,registry:s.registry,role:'operator',tenure:'shift:1',
  client:remote.createCooperativeClient({url,serviceId:s.serviceId,coordinatorPrivateKey:s.coordinator.privateKey,servicePublicKey:s.provider.publicKey,...options})});
const ticket=n=>({operationId:'job:'+n,businessKey:'case:'+n,tool:'ticket.create',arguments:{title:'Synthetic '+n}});
const invocation=run=>run.execution.invocation?.status;

/** Fills the destination up to its limit quickly: admits operations locally and prepares them on one checkpoint. */
async function fill(s,url,operations){
  for(const operation of operations)await s.admitOnly(operation);
  const client=remote.createCooperativeClient({url,serviceId:s.serviceId,coordinatorPrivateKey:s.coordinator.privateKey,servicePublicKey:s.provider.publicKey});
  assert.equal((await client.checkpointHistory(s.store)).result.state,'CHECKPOINTED');
  for(const operation of operations)assert.equal((await client.prepare(s.wire(operation))).result.state,'PENDING');
}
const numbers=(from,to)=>Array.from({length:to-from+1},(_,index)=>from+index);

// A destination takes 256 operations. Each request used to replay the history once more for every stored attempt: with
// 2,000 ms per request, then the default, the calls ended OUTCOME_UNKNOWN from about the thirtieth on, admitted and never sent.
test('60 calls one after the other with default settings, then a new host, a restarted destination with 200 attempts, and the last of 256',async t=>{
  const s=await setup(t);await s.destination.close();
  let destination=await start(t,s),executor=host(s,destination.url);
  const submitted=async n=>{const run=await executor.run(ticket(n));assert.equal(invocation(run),'SUBMITTED',`call ${n}: ${run.diagnostic}`);};
  for(const n of numbers(1,60))await submitted(n);
  executor.close();executor=host(s,destination.url);await submitted(61);
  await fill(s,destination.url,numbers(62,200).map(ticket));
  executor.close();await destination.stop();destination=await start(t,s);executor=host(s,destination.url);await submitted(201);
  await fill(s,destination.url,numbers(202,254).map(ticket));await submitted(255);await submitted(256);
  const full=await executor.run(ticket(257));
  assert.equal(invocation(full),'OUTCOME_UNKNOWN');assert.equal(full.serviceReport.result.code,'CAPACITY_EXHAUSTED');
  assert.match(full.diagnostic,/before anything was applied \(CAPACITY_EXHAUSTED\).*new destination in an empty directory/);
  assert.equal((await executor.run(ticket(1))).execution.result.status,'RETRY');
  executor.close();await destination.stop();await s.restart();
  const {attempts,effects}=s.destination.inspect();assert.equal(attempts.length,256);
  assert.deepEqual(effects.map(effect=>effect.businessKey),[...numbers(1,61),201,255,256].map(n=>'case:'+n));
});

// Counted, not timed, so that it says the same on a busy machine.
test('twelve attempts with a head each cost the destination no more hashes and signature checks than twelve with one head',async t=>{
  const cost=async ownHeads=>{
    const s=await setup(t),take=async numbers=>{assert.equal((await s.checkpoint()).result.state,'CHECKPOINTED');for(const n of numbers)assert.equal((await s.client.prepare(s.wire(ticket(n)))).result.state,'PENDING');};
    for(const n of numbers(1,12)){await s.admitOnly(ticket(n));if(ownHeads)await take([n]);}
    if(!ownHeads)await take(numbers(1,12));
    const counted={createHash:0,hash:0,verify:0};
    const mocks=Object.keys(counted).map(name=>{const real=crypto[name];return t.mock.method(crypto,name,function(...values){counted[name]++;return Reflect.apply(real,this,values);});});
    syncBuiltinESMExports();let attempts;try{({attempts}=s.destination.inspect());}finally{for(const mocked of mocks)mocked.mock.restore();syncBuiltinESMExports();}
    assert.equal(new Set(attempts.map(attempt=>attempt.checkpointHead.position)).size,ownHeads?12:1);assert.ok(counted.createHash>0,'premise: the count works');
    return counted;
  };
  const one=await cost(false);assert.deepEqual(await cost(true),one);
});

test('protected evidence: every restrict closes the access; the one after 256 operations is refused with the reason and what to do',async t=>{
  const parent=realpathSync(tracked(mkdtempSync(join(tmpdir(),'ev-')))),bundleDirectory=join(parent,'bundle');mkdirSync(bundleDirectory,{mode:0o700});
  const body=Buffer.from('Synthetic.\n'),token='7'.repeat(64),sha=value=>createHash('sha256').update(value).digest('hex'),socketPath=join(parent,'r.sock');
  writeFileSync(join(bundleDirectory,'case.txt'),body,{mode:0o400});
  const evidence={bundleDirectory,resource:'evidence:synthetic',files:[{name:'case.txt',bytes:body.length,sha256:sha(body)}],reviewerTokenHash:sha(token),socketPath};
  const {registry}=protectedEvidenceProfile(evidence);
  const s=await setup(t,{tools:registry.tools,serviceId:registry.serviceId,registryAccount:registry.account,destinationFactory:remote.createProtectedEvidenceDestination,destinationConfig:{evidence,initialize:true}});
  await s.destination.close();
  const destination=await start(t,s,evidence);let executor=host(s,destination.url);t.after(()=>executor.close());
  const access=async()=>(await remote.readProtectedEvidence({socketPath,token})).status;
  const change=n=>({operationId:'job:'+n,businessKey:'change:'+n,tool:n%2?'evidence.restrict':'evidence.restore',arguments:{reason:'Synthetic'}});
  const changed=async n=>{const run=await executor.run(change(n));assert.equal(invocation(run),'SUBMITTED',`change ${n}: ${run.diagnostic}`);assert.equal(await access(),n%2?403:200,`access after change ${n}`);};
  for(const n of numbers(1,60))await changed(n);
  executor.close();executor=host(s,destination.url);
  await fill(s,destination.url,numbers(61,254).map(change));await changed(255);await changed(256);
  const refused=await executor.run(change(257));
  assert.equal(refused.serviceReport.result.code,'CAPACITY_EXHAUSTED');assert.match(refused.diagnostic,/the access is still open: stop the destination program/);
  assert.equal(await access(),200);await destination.stop();
  await assert.rejects(access(),code('ENOENT'));
});

// The time a destination has accepted is its floor, also when the checkpoint brings no new record: otherwise a clock that goes
// back afterwards revives a permission that had expired.
test('a repeated checkpoint at the same head keeps the later time, through a restart too',async t=>{
  const s=await setup(t),key=await prepared(s);
  s.setTime(500);assert.equal((await s.checkpoint()).result.state,'CHECKPOINTED');assert.equal(s.destination.inspect().lastTime,500);
  s.setTime(499);assert.equal((await s.client.commit(key)).result.code,'CLOCK_INVALID');
  await s.restart();assert.equal((await s.client.commit(key)).result.code,'CLOCK_INVALID');assert.equal(s.destination.inspect().effects.length,0);
});

test('a saved attempt whose head is not the history\'s head at that position is refused at the start',async t=>{
  const s=await setup(t);await s.executor.run(ticket(1));s.setTime(150);await s.executor.run(ticket(2));
  const path=join(s.directory,'snapshot.bin'),original=readFileSync(path);await s.destination.close();
  const {checksum,...stored}=decodeTransport(original);assert.equal(checksum,canonicalDigest(stored));
  const [first]=stored.state.attempts;assert.ok(first.checkpointHead.position<stored.state.checkpoint.head.position,'premise: an earlier position');
  const {hash,position,canonicalTime}=first.checkpointHead;
  for(const checkpointHead of [{hash:'0x'+'a'.repeat(64),position,canonicalTime},{hash,position:position-1,canonicalTime},{hash,position,canonicalTime:canonicalTime-1}]){
    const changed={...first,checkpointHead,report:{...first.report,checkpointHash:checkpointHead.hash}};
    const body={...stored,state:{...stored.state,attempts:[changed,...stored.state.attempts.slice(1)]}};
    writeFileSync(path,encodeTransport({...body,checksum:canonicalDigest(body)}));
    await assert.rejects(async()=>(await remote.createCooperativeDestination(s.destinationOptions)).close(),code('STORAGE_UNAVAILABLE'));
  }
  writeFileSync(path,original);await s.restart();assert.equal(s.destination.inspect().effects.length,2);
});

/** A client whose destination takes the request and never answers. */
async function silent(t,s,timeoutMs){
  const server=http.createServer(()=>{});server.listen(0,'127.0.0.1');await once(server,'listening');
  t.after(()=>{server.closeAllConnections();server.close();});
  return remote.createCooperativeClient({url:'http://127.0.0.1:'+server.address().port,serviceId:s.serviceId,coordinatorPrivateKey:s.coordinator.privateKey,servicePublicKey:s.provider.publicKey,timeoutMs});
}
const withClient=(t,s,client)=>{const executor=remote.createCooperativeExecutor({local:s.local,client,registry:s.registry,role:'operator',tenure:'shift:1'});t.after(()=>executor.close());return executor;};

test('no answer in time, before the commit: the diagnostic names the timeout; a new operation ID with the same business key applies the work once',async t=>{
  const s=await setup(t),away=withClient(t,s,await silent(t,s,50)),recovery=remote.createCooperativeRecovery({local:s.local,client:s.client,registry:s.registry});t.after(()=>recovery.close());
  const lost=await away.run(ticket(1));assert.equal(invocation(lost),'OUTCOME_UNKNOWN');
  assert.match(lost.diagnostic,/did not answer checkpoint-begin within 50 ms \(the client's timeoutMs\)\. This run asked for no commit, so it applied nothing\./);
  assert.equal((await s.executor.run(ticket(1))).execution.result.status,'OUTCOME_UNKNOWN','the ID is used up');
  assert.equal((await recovery.lookup(ticket(1))).serviceReport.result.state,'UNKNOWN');
  assert.equal(invocation(await s.executor.run({...ticket(1),operationId:'job:1b'})),'SUBMITTED');
  assert.equal((await s.executor.run({...ticket(1),operationId:'job:1c'})).serviceReport.result.code,'BUSINESS_KEY_CONFLICT');
  assert.equal(s.destination.inspect().effects.length,1);
});
for(const [name,stop,said] of [['a stopped destination',s=>s.destination.close(),/^The destination could not be reached, or the connection broke off: its program may have stopped\./],['a closed executor',s=>s.executor.close(),/^This executor is closed\./]])
  test(`${name}: the diagnostic says so, and that nothing was applied`,async t=>{
    const s=await setup(t);await stop(s);const run=await s.executor.run(ticket(1));
    assert.equal(invocation(run),'OUTCOME_UNKNOWN');assert.match(run.diagnostic,said);assert.match(run.diagnostic,/applied nothing\. The operation ID is used up; the README says how to go on\.$/);
  });
test('no answer in time to the commit: the work may have been applied; after a cancellation it needs a new business key too',async t=>{
  const s=await setup(t),{commit}=await silent(t,s,50),cut=withClient(t,s,{...s.client,commit}),recovery=remote.createCooperativeRecovery({local:s.local,client:s.client,registry:s.registry});t.after(()=>recovery.close());
  assert.match((await cut.run(ticket(1))).diagnostic,/did not answer commit within 50 ms.*may have been applied: look it up/);
  assert.equal((await recovery.lookup(ticket(1))).serviceReport.result.state,'PENDING');
  assert.equal((await recovery.cancel(ticket(1))).serviceReport.result.state,'CANCELLED');
  assert.equal((await s.executor.run({...ticket(1),operationId:'job:1b'})).serviceReport.result.code,'BUSINESS_KEY_CONFLICT');
  assert.equal(invocation(await s.executor.run(ticket(2))),'SUBMITTED');assert.equal(s.destination.inspect().effects.length,1);
});

test('the default wait is 10,000 ms, and the history is not held meanwhile: another host goes on, and the owner ends the permission',async t=>{
  const s=await setup(t),waits=t.mock.method(AbortSignal,'timeout'),held=[];let over=false;
  const server=http.createServer((request,response)=>{if(over)request.socket.destroy();else held.push(response);});server.listen(0,'127.0.0.1');await once(server,'listening');
  t.after(()=>{server.closeAllConnections();server.close();});
  const away=host(s,'http://127.0.0.1:'+server.address().port);t.after(()=>away.close());
  const asked=once(server,'request');let ended=false;const waiting=away.run(ticket(1)).finally(()=>{ended=true;});await asked;
  assert.deepEqual(waits.mock.calls[0].arguments,[10000]);
  assert.equal(invocation(await s.executor.run(ticket(2))),'SUBMITTED');await s.owner.revoke('tools');
  assert.equal((await s.executor.run(ticket(3))).execution.status,'NOT_AUTHORIZED');assert.equal(ended,false,'premise: the first call still waits');
  over=true;held[0].socket.destroy();assert.equal(invocation(await waiting),'OUTCOME_UNKNOWN');
  assert.deepEqual(s.destination.inspect().effects.map(effect=>effect.businessKey),['case:2']);
});

/** The real destination, but every answer to the named request comes too late, as on a machine that is busy. */
function late(t,operation,sent=()=>true){
  const real=globalThis.fetch;let busy=true;
  t.mock.method(globalThis,'fetch',async(url,options)=>{
    const name=decodeTransport(options.body).body.operation;
    if(busy&&!sent(name))throw new TypeError('fetch failed');
    const response=await real(url,{...options,signal:undefined});
    if(busy&&operation(name)){await response.arrayBuffer();throw new DOMException('The operation was aborted due to timeout','TimeoutError');}
    return response;
  });
  return ()=>{busy=false;};
}
for(const slow of ['checkpoint-begin','checkpoint-chunk','checkpoint-commit','prepare','commit'])test(`a busy destination that answers ${slow} too late does not stop: the same host goes on, and nothing is applied twice`,async t=>{
  const s=await setup(t),recovered=late(t,name=>name===slow||name==='checkpoint-abort'),lost=await s.executor.run(ticket(1));
  assert.equal(invocation(lost),'OUTCOME_UNKNOWN');assert.match(lost.diagnostic,new RegExp('did not answer '+slow+' within'));recovered();
  assert.equal(invocation(await s.executor.run(ticket(2))),'SUBMITTED');await s.executor.run(ticket(1));
  assert.deepEqual(s.destination.inspect().effects.map(effect=>effect.businessKey),slow==='commit'?['case:1','case:2']:['case:2']);
});
test('a host that ends with its transfer unfinished: the next host is told to restart the destination, and goes on after that',async t=>{
  const s=await setup(t),recovered=late(t,name=>name==='checkpoint-chunk',name=>name!=='checkpoint-abort');
  assert.equal(invocation(await s.executor.run(ticket(1))),'OUTCOME_UNKNOWN');s.executor.close();recovered();
  const refused=await withClient(t,s,remote.createCooperativeClient({url:s.destination.url,serviceId:s.serviceId,coordinatorPrivateKey:s.coordinator.privateKey,servicePublicKey:s.provider.publicKey})).run(ticket(2));
  assert.equal(invocation(refused),'OUTCOME_UNKNOWN');assert.match(refused.diagnostic,/unfinished transfer of another host program \(TRANSFER_CONFLICT\).*restart the destination/);
  await s.restart();const next=withClient(t,s,s.client);
  assert.equal(invocation(await next.run(ticket(3))),'SUBMITTED');await next.run(ticket(1));await next.run(ticket(2));
  assert.deepEqual(s.destination.inspect().effects.map(effect=>effect.businessKey),['case:3']);
});
