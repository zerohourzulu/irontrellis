import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {setup} from '../../remote-tools/test/helpers.mjs';
import {lossyRelay} from './cooperative-test-relay.mjs';
import {createCooperativeGateway,cancellationIdentity} from '../dist/cooperative.mjs';
import {createTaskManager,routeTaskRequest,TASKS_EXTENSION} from '../dist/tasks.mjs';
import {operationIdentity} from '../dist/gateway.js';
async function fixture(t,options={}){
 const f=await setup(t,options),relay=await lossyRelay(f.destination.url),storage=join(f.dir,'gateway');mkdirSync(storage,{mode:0o700});
 const tool=f.registry.tools[0];await f.owner.grant({id:'inspect',to:'bea',actions:['inspect-operation'],resources:[tool.resource],expiresAt:500});
 const config={local:f.local,storage,registry:{serviceId:f.registry.serviceId,account:f.registry.account,tools:f.registry.tools},destination:{url:relay.url,serviceId:f.serviceId,coordinatorPrivateKey:f.coordinator.privateKey,servicePublicKey:f.provider.publicKey},operations:[{name:'job',tool:tool.id,businessKey:'synthetic:1',role:'operator',tenure:'shift:1'}]};
 const gateways=[];t.after(async()=>{for(const g of gateways)await g.close();await relay.close()});
 return {...f,relay,config,operationId:operationIdentity(f.local.domain,'synthetic:1'),async open(extra={}){const g=await createCooperativeGateway({...config,...extra});gateways.push(g);return g}};
}
const args={title:'Synthetic gateway job'};
test('cooperative actual format2 engine executes once and recovers exact immutable request',async t=>{
 const f=await fixture(t),g=await f.open(),first=await g.run('job',args);assert.equal(first.status,'RESPONSE_RETAINED',JSON.stringify(first));assert.equal(first.serviceState,'APPLIED');
 assert.equal(f.store.state().intentAdmissions.has(f.operationId),true);assert.equal((await g.run('job',args)).status,'RECONCILIATION_ONLY');
 assert.equal((await g.run('job',{title:'changed'})).reason,'OPERATION_CONFLICT');assert.equal(f.destination.inspect().effects.length,1);
 await g.close();const next=await f.open();assert.equal((await next.recover('job')).serviceState,'APPLIED');assert.equal(f.destination.inspect().effects.length,1);
});
test('cooperative separate cancellation admission reports too late without redispatch',async t=>{
 const f=await fixture(t),g=await f.open();await g.run('job',args);
 assert.equal((await g.cancel('job')).reason,'INSPECTION_DENIED');await f.owner.grant({id:'cancel',to:'bea',actions:['cancel-operation'],resources:[f.operationId],expiresAt:500});
 const cancelled=await g.cancel('job');assert.equal(cancelled.serviceState,'TOO_LATE',JSON.stringify(cancelled));
 assert.ok(f.store.state().intentAdmissions.has(cancellationIdentity(f.local.domain,'synthetic:1')));assert.equal(f.destination.inspect().effects.length,1);
 assert.equal((await g.cancel('job')).cancellationRequestSent,false);
});
test('cooperative auth revocation during signing prevents Core admission and external effects',async t=>{
 const f=await fixture(t);let active=true;const g=await f.open({local:{...f.local,async signHash(h){active=false;return f.local.signHash(h)}}});
 const guard=()=>{if(!active)throw Object.assign(new Error('ACCESS_NOT_CURRENT'),{code:'ACCESS_NOT_CURRENT'})};
 const result=await g.run('job',args,{assertCurrent:guard});assert.equal(result.status,'REFUSED');assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.store.state().intentAdmissions.size,0);
});
test('cooperative Core retirement denies recovery after a prior authorized effect',async t=>{
 const f=await fixture(t),g=await f.open();await f.owner.revoke('tools');await f.owner.grant({id:'new',to:'bea',actions:[f.registry.tools[0].action],resources:[f.registry.tools[0].resource],expiresAt:500});
 const result=await g.run('job',args);assert.equal(result.serviceState,'APPLIED');await f.owner.advanceEpoch({agent:'bea',from:1,to:2});assert.equal((await g.recover('job')).reason,'RUNTIME_NOT_CURRENT');assert.equal(f.destination.inspect().effects.length,1);
});
test('tasks use fixed business identity and recheck authority on cached result and restart',async t=>{
 const f=await fixture(t),g=await f.open(),binding={id:'a',subject:'alice',clientId:'client'},m=createTaskManager({gateway:g,config:f.config,binding,now:()=>100});
 t.after(()=>m.close());let active=true;const guard=()=>{if(!active)throw Object.assign(new Error('ACCESS_NOT_CURRENT'),{code:'ACCESS_NOT_CURRENT'})};
 const started=await m.start('job',args,guard);assert.equal(started.resultType,'task');await m.close();
 const complete=await m.get(started.taskId,guard);assert.equal(complete.status,'completed',JSON.stringify(complete));assert.equal(f.destination.inspect().effects.length,1);
 await assert.rejects(m.start('job',{title:'changed'},guard),{code:'OPERATION_CONFLICT'});active=false;await assert.rejects(m.get(started.taskId,guard),{code:'ACCESS_NOT_CURRENT'});active=true;
 const next=createTaskManager({gateway:g,config:f.config,binding,now:()=>101});assert.equal((await next.get(started.taskId,guard)).status,'completed');assert.equal(f.destination.inspect().effects.length,1);await next.close();
});
test('task handles, capabilities, mirrored protocol version and immutable arguments do not confer authority',async t=>{
 const f=await fixture(t),g=await f.open(),m=createTaskManager({gateway:g,config:f.config,binding:{id:'a',subject:'alice',clientId:'client'},now:()=>100});t.after(()=>m.close());
 const meta={'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{extensions:{[TASKS_EXTENSION]:{}}}};
 const req={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'job',arguments:args,_meta:meta}},headers={'mcp-protocol-version':'2026-07-28','mcp-method':'tools/call','mcp-name':'job'};
 assert.ok((await routeTaskRequest(m,req,{...headers,'mcp-name':'other'},()=>{})).error);
 const response=await routeTaskRequest(m,req,headers,()=>{});assert.equal(response.result.resultType,'task');await m.close();
 await assert.rejects(m.get('irontrellis-task:wrong',()=>{}),{code:'TASK_NOT_FOUND'});
});
test('lost cooperative commit reply remains unknown and recovers without redelivery after restart',async t=>{
 const f=await fixture(t),g=await f.open();f.relay.behavior.dropAfter='commit';
 assert.equal((await g.run('job',args)).status,'OUTCOME_UNKNOWN');assert.equal(f.destination.inspect().effects.length,1);await g.close();
 const next=await f.open(),recovered=await next.recover('job');assert.equal(recovered.serviceState,'APPLIED');assert.equal(recovered.dispatchPerformed,false);assert.equal(f.relay.counts.commit,1);assert.equal(f.relay.counts.prepare,1);
});
test('revocation after prepare prevents commit even when replacement grant allows the same operation',async t=>{
 const f=await fixture(t),g=await f.open();f.relay.behavior.after=async operation=>{if(operation==='prepare'){await f.owner.revoke('tools');await f.owner.grant({id:'replacement',to:'bea',actions:[f.registry.tools[0].action],resources:[f.registry.tools[0].resource],expiresAt:500})}};
 assert.equal((await g.run('job',args)).status,'OUTCOME_UNKNOWN');assert.equal(f.relay.counts.prepare,1);assert.equal(f.relay.counts.commit,0);assert.equal(f.destination.inspect().effects.length,0);
 assert.equal((await g.recover('job')).serviceState,'PENDING');
});
test('pending cancellation has its own Core admission and no original redispatch',async t=>{
 const f=await fixture(t),g=await f.open();f.relay.behavior.dropBefore='commit';assert.equal((await g.run('job',args)).status,'OUTCOME_UNKNOWN');
 await f.owner.grant({id:'cancel',to:'bea',actions:['cancel-operation'],resources:[f.operationId],expiresAt:500});
 const result=await g.cancel('job');assert.equal(result.serviceState,'CANCELLED');assert.ok(f.store.state().intentAdmissions.has(result.cancellationId));assert.equal(f.destination.inspect().effects.length,0);
 assert.equal((await g.cancel('job')).cancellationRequestSent,false);assert.equal(f.relay.counts.cancel,1);
});
test('lost cancellation reply stays unknown; signed status recovers without resending cancellation',async t=>{
 const f=await fixture(t),g=await f.open();f.relay.behavior.dropBefore='commit';await g.run('job',args);await f.owner.grant({id:'cancel',to:'bea',actions:['cancel-operation'],resources:[f.operationId],expiresAt:500});
 f.relay.behavior.dropAfter='cancel';assert.equal((await g.cancel('job')).status,'OUTCOME_UNKNOWN');assert.equal((await g.cancel('job')).status,'OUTCOME_UNKNOWN');assert.equal(f.relay.counts.cancel,1);
 assert.equal((await g.recover('job')).serviceState,'CANCELLED');assert.equal(f.relay.counts.cancel,1);
});
test('observation requires separate current authority and records retained report with no dispatch',async t=>{
 const f=await fixture(t),g=await f.open();await g.run('job',args);assert.equal((await g.observe('job')).reason,'INSPECTION_DENIED');
 await f.owner.grant({id:'observe',to:'bea',actions:['OBSERVE_OUTCOME'],resources:[f.operationId],expiresAt:500});
 const result=await g.observe('job');assert.equal(result.status,'OBSERVATION_RECORDED',JSON.stringify(result));assert.equal(result.externalOutcome,'NOT_PROVEN');assert.equal(result.dispatchPerformed,false);assert.equal(f.relay.counts.commit,1);
});
test('task context crossing fails despite same durable task handle',async t=>{
 const f=await fixture(t),g=await f.open(),first=createTaskManager({gateway:g,config:f.config,binding:{id:'a',subject:'alice',clientId:'client'},now:()=>100});
 const result=await first.start('job',args,()=>{});await first.close();const other=createTaskManager({gateway:g,config:f.config,binding:{id:'b',subject:'alice',clientId:'client'},now:()=>100});
 await assert.rejects(other.get(result.taskId,()=>{}),{code:'TASK_CONFLICT'});await other.close();assert.equal(f.destination.inspect().effects.length,1);
});
test('asynchronous guards and thenables cannot authorize cooperative work or tasks',async t=>{
 const f=await fixture(t),g=await f.open();
 for(const assertCurrent of [async()=>{},async()=>{throw Error('PRIVATE')},()=>({then(){}}),()=>true])assert.equal((await g.run('job',args,{assertCurrent})).status,'REFUSED');
 const m=createTaskManager({gateway:g,config:f.config,binding:{id:'a',subject:'alice',clientId:'client'},now:()=>100});await assert.rejects(m.start('job',args,async()=>{}),{code:'ACCESS_NOT_CURRENT'});await m.close();assert.equal(f.destination.inspect().effects.length,0);
});
test('manual task routing rejects malformed envelopes and legacy namespaces before admission',async t=>{
 const f=await fixture(t),g=await f.open(),m=createTaskManager({gateway:g,config:f.config,binding:{id:'a',subject:'alice',clientId:'client'},now:()=>100});t.after(()=>m.close());
 const meta={'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{extensions:{[TASKS_EXTENSION]:{}}}};
 const base={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'job',arguments:args,_meta:meta}},headers={'mcp-protocol-version':'2026-07-28','mcp-method':'tools/call','mcp-name':'job'};
 for(const req of [{...base,extra:true},{...base,id:null},{...base,params:{...base.params,actor:'other'}},{...base,params:{...base.params,arguments:[]}}, {...base,params:{...base.params,_meta:{...meta,'io.modelcontextprotocol/protocolVersion':'2025-03-26'}}},JSON.parse('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"__proto__":{"name":"job"}}}')]){
  const reply=await routeTaskRequest(m,req,headers,()=>{});assert.ok(reply===null||reply.error);
 }
 assert.equal(await routeTaskRequest(m,{...base,method:'continuity_tasks/get'},headers,()=>{}),null);
 const getter={get method(){throw Error('Should not execute getter')}};assert.ok((await routeTaskRequest(m,getter,headers,()=>{})).error);assert.equal(f.destination.inspect().effects.length,0);
});
test('revocation during checkpoint begin prevents all subsequent private history hops',async t=>{
 const f=await fixture(t),g=await f.open();let active=true;const observed=[];
 f.relay.behavior.before=operation=>observed.push({operation,active});f.relay.behavior.after=operation=>{if(operation==='checkpoint-begin')active=false};
 const result=await g.run('job',args,{assertCurrent(){if(!active)throw Object.assign(Error('ACCESS_NOT_CURRENT'),{code:'ACCESS_NOT_CURRENT'})}});
 assert.equal(result.status,'REFUSED');assert.deepEqual(observed,[{operation:'checkpoint-begin',active:true}]);assert.equal(f.destination.inspect().effects.length,0);
});
test('malformed task JSON-RPC IDs produce null-ID Invalid Request responses',async t=>{
 const f=await fixture(t),g=await f.open(),m=createTaskManager({gateway:g,config:f.config,binding:{id:'a',subject:'alice',clientId:'client'},now:()=>100});t.after(()=>m.close());
 for(const id of [null,true,{},[],1.5]){const response=await routeTaskRequest(m,{jsonrpc:'2.0',id,method:'tasks/get',params:{taskId:'untrusted'}},{},()=>{});assert.equal(response.id,null);assert.equal(response.error.code,-32600)}
 assert.equal(f.destination.inspect().effects.length,0);
});

// SPEC §5.1.1: the cooperative gateway runs on the attempt-duty edition, E5 or (version set 2.1) E8, read from the
// genesis (policyIsAttemptDutyEdition); its profile tuple is the history's own.
test('cooperative editions: E5 (2.0) and E8 (2.1) run the same job; E6, E9 and E1 are PROFILE_MISMATCH alike',async t=>{
 const core=await import('@ramex-labs/irontrellis');
 const runs=[];
 for(const [versionSet,edition] of [['2.0','E5'],['2.1','E8']]){
  const f=await fixture(t,{versionSet}),g=await f.open();
  const hash=f.store.state().genesis.adapterPolicyHash;assert.equal(hash,core.ADAPTER_POLICY_HASHES[edition],versionSet);
  const first=await g.run('job',args),again=await g.run('job',args);
  const profile=f.store.state().intentAdmissions.get(f.operationId).adapterIdentity.adapterProfile;
  assert.deepEqual(profile,core.approvedAdapterProfileForPolicy(hash,core.REMOTE_SERVICE_REPORT_ADAPTER_ID),`${edition}: its own tuple`);
  runs.push({first:[first.status,first.serviceState],again:again.status,effects:f.destination.inspect().effects.length});
 }
 assert.deepEqual(runs[1],runs[0],'E5 and E8 behave alike');
 for(const [versionSet,createOwner,edition] of [['2.0',core.createLocalReviewOwner,'E6'],['2.1',core.createLocalReviewOwner,'E9'],['2.1',core.createLocalOwner,'E1']]){
  const f=await fixture(t,{versionSet,createOwner});
  assert.equal(f.store.state().genesis.adapterPolicyHash,core.ADAPTER_POLICY_HASHES[edition]);
  await assert.rejects(f.open(),e=>e.code==='PROFILE_MISMATCH'||e.message==='PROFILE_MISMATCH',edition);
 }
});

test('cooperative denied action returns the Core verdict and records the exact refusal without dispatch',async t=>{
 const f=await fixture(t),g=await f.open();await f.owner.revoke('tools');
 const denied=await g.run('job',args);
 assert.equal(denied.status,'DENIED',JSON.stringify(denied));assert.equal(denied.reason,'CORE_POLICY');assert.equal(denied.decision,'DENY');
 assert.equal(denied.action,f.registry.tools[0].action);assert.equal(denied.resource,f.registry.tools[0].resource);assert.equal(denied.executionCapability,false);
 assert.equal(denied.refusal.recorded,true,JSON.stringify(denied));
 const state=f.store.state(),events=state.events.filter(e=>e.type==='REQUEST_REFUSED');assert.equal(events.length,1);
 assert.equal(events[0].id,denied.refusal.eventId);assert.equal(events[0].data.request.action,denied.action);assert.equal(events[0].data.request.resource,denied.resource);
 assert.equal(typeof events[0].data.request.termsCommitment,'string');assert.equal(state.intentAdmissions.size,0);assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.relay.counts.prepare,0);assert.equal(f.relay.counts.commit,0);
});

test('cooperative action denial remains DENIED when the refusal signer fails',async t=>{
 const f=await fixture(t);let signs=0;const g=await f.open({local:{...f.local,async signHash(){signs++;throw Error('private signer detail')}}});await f.owner.revoke('tools');
 const denied=await g.run('job',args);assert.equal(denied.status,'DENIED',JSON.stringify(denied));assert.equal(denied.reason,'CORE_POLICY');assert.equal(denied.decision,'DENY');
 assert.equal(denied.refusal.recorded,false);assert.equal(typeof denied.refusal.reason,'string');assert.equal(JSON.stringify(denied).includes('private signer detail'),false);assert.ok(signs>=1);
 assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.relay.counts.prepare,0);assert.equal(f.store.state().intentAdmissions.size,0);
});

test('cooperative inspection denial precedes action disclosure or recording',async t=>{
 const f=await fixture(t),g=await f.open();await f.owner.revoke('tools');await f.owner.revoke('inspect');
 const result=await g.run('job',args);assert.equal(result.status,'REFUSED');assert.equal(result.reason,'INSPECTION_DENIED');assert.equal(result.why,undefined);
 assert.equal(f.store.state().events.some(e=>e.type==='REQUEST_REFUSED'),false);assert.equal(f.destination.inspect().effects.length,0);
});

test('cooperative amount denial records the same projected request rather than a different authorization',async t=>{
 const tools=[{id:'transfer',action:'spend',resource:'vault:synthetic',fields:{quantity:'amount',target:'identifier'},projection:{amount:'quantity',counterparty:'target',unit:'credit'}}];
 const f=await fixture(t,{tools}),g=await f.open();await f.owner.revoke('tools');await f.owner.grant({id:'limited',to:'bea',actions:['spend'],resources:['vault:synthetic'],expiresAt:500,maxAmount:10n});
 const denied=await g.run('job',{quantity:'11',target:'recipient:synthetic'});assert.equal(denied.status,'DENIED',JSON.stringify(denied));assert.equal(denied.decision,'DENY');assert.equal(denied.refusal.recorded,true,JSON.stringify(denied));
 const event=f.store.state().events.find(e=>e.id===denied.refusal.eventId);assert.equal(event.data.request.amount,'11');assert.equal(event.data.request.counterpartyId,'recipient:synthetic');
 assert.equal(typeof event.data.request.termsCommitment,'string');assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.relay.counts.prepare,0);
});

test('cooperative budget denial is reproduced as a BUDGET refusal',async t=>{
 const tools=[{id:'transfer',action:'spend',resource:'vault:synthetic',fields:{quantity:'amount'},projection:{amount:'quantity',unit:'credit'}}];
 const f=await fixture(t,{tools}),g=await f.open();
 await f.owner.declareBudget({budgetId:'budget:synthetic',subjects:{actorIds:['bea'],roleIds:null,actions:['spend'],resources:null},metric:'amount',period:{kind:'NONE'},amountCap:'10',countCap:null,perOperationCap:null,notBefore:null,expiresAt:null});
 const denied=await g.run('job',{quantity:'11'});assert.equal(denied.status,'DENIED',JSON.stringify(denied));assert.equal(denied.decision,'DENY');assert.equal(denied.refusal.recorded,true,JSON.stringify(denied));
 const event=f.store.state().events.find(e=>e.id===denied.refusal.eventId);assert.equal(event.data.refusalSource,'BUDGET');assert.equal(event.data.budgetId,'budget:synthetic');assert.equal(event.data.request.amount,'11');
 assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.relay.counts.prepare,0);
});

test('cooperative denial withholds details if access is revoked during refusal signing',async t=>{
 const f=await fixture(t);let active=true,signs=0;
 const g=await f.open({local:{...f.local,async signHash(h){signs++;active=false;return f.local.signHash(h)}}});
 await f.owner.revoke('tools');
 const result=await g.run('job',args,{assertCurrent(){if(!active)throw Object.assign(Error('ACCESS_NOT_CURRENT'),{code:'ACCESS_NOT_CURRENT'})}});
 assert.ok(signs>0);assert.equal(active,false);assert.equal(result.status,'REFUSED');
 assert.equal(result.historyHead,undefined);assert.equal(result.why,undefined);assert.equal(result.refusal,undefined);
 assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.relay.counts.prepare,0);assert.equal(f.relay.counts.commit,0);
});

test('cooperative denial withholds details if inspection expires during refusal signing',async t=>{
 const f=await fixture(t);let clock=100,signs=0;
 const g=await f.open({local:{...f.local,now:()=>clock,async signHash(h){signs++;clock=500;return f.local.signHash(h)}}});
 await f.owner.revoke('tools');const result=await g.run('job',args);
 assert.ok(signs>0);assert.equal(result.status,'REFUSED');assert.equal(result.reason,'INSPECTION_DENIED');
 assert.equal(result.historyHead,undefined);assert.equal(result.why,undefined);assert.equal(result.refusal,undefined);
 assert.equal(f.destination.inspect().effects.length,0);assert.equal(f.relay.counts.prepare,0);assert.equal(f.relay.counts.commit,0);
});

// MR-351 row 66 (f21 round 4, U6): a task id and an operation id hold a colon, which on Windows names an alternate data stream
// of a file ("irontrellis-task", "mcp"), not a file of its own: readdirSync never lists it. So on Windows both writers name
// their files with each ':' as '_' (tasks.mjs path, cooperative.mjs fileStem), and by the id itself elsewhere. The restart and
// context tests above find the files again by the same rule whatever it is; this one asserts the rule itself, on the names in
// the storage folder, for both writers, and that the files are found again after a restart.
test('MR-351 row 66: task and cooperative files are named by their id with each colon as an underscore on Windows and by the id itself elsewhere, the same rule in both writers',async t=>{
 const f=await fixture(t),g=await f.open(),binding={id:'a',subject:'alice',clientId:'client'},m=createTaskManager({gateway:g,config:f.config,binding,now:()=>100});
 t.after(()=>m.close());
 const started=await m.start('job',args,()=>{});await m.close();
 assert.equal((await m.get(started.taskId,()=>{})).status,'completed');assert.equal(f.destination.inspect().effects.length,1);
 assert.match(started.taskId,/^irontrellis-task:[0-9a-f]{64}$/,'setup: the task id holds a colon');assert.match(f.operationId,/^mcp:[0-9a-f]+$/,'setup: the operation id holds a colon');
 const win=process.platform==='win32',stem=id=>win?id.replaceAll(':','_'):id,names=readdirSync(f.config.storage).sort();
 assert.ok(names.includes(stem(started.taskId)+'.request.json'),'the task writer names its request '+stem(started.taskId)+'.request.json: '+names.join(', '));
 assert.ok(names.includes(stem(f.operationId)+'.request.json'),'the cooperative writer names its request '+stem(f.operationId)+'.request.json: '+names.join(', '));
 const own=names.filter(n=>n.startsWith(stem(started.taskId)+'.')||n.startsWith(stem(f.operationId)+'.'));
 assert.deepEqual(names.filter(n=>/^(irontrellis-task|mcp)[^0-9a-f]?[0-9a-f]{20}/.test(n)&&!own.includes(n)),[],'every task or job file is named by the one rule');
 if(win)assert.deepEqual(names.filter(n=>n.includes(':')||n==='irontrellis-task'||n==='mcp'),[],'no colon name, and no file whose alternate data stream a colon would name');
 const next=createTaskManager({gateway:g,config:f.config,binding,now:()=>101});
 assert.equal((await next.get(started.taskId,()=>{})).status,'completed','the files are found again by the same names after a restart');await next.close();
});
test('a checkpoint transfer that broke off does not block the next cooperative job',async t=>{
 const f=await fixture(t),g=await f.open({operations:[f.config.operations[0],{...f.config.operations[0],name:'next',businessKey:'synthetic:2'}]});f.relay.behavior.dropBefore='checkpoint-chunk';
 assert.equal((await g.run('job',args)).status,'OUTCOME_UNKNOWN');f.relay.behavior.dropBefore=undefined;
 assert.equal((await g.run('next',args)).serviceState,'APPLIED');assert.equal(f.destination.inspect().effects.length,1);
});
test('a checkpoint transfer stopped by a revocation is withdrawn by the next allowed cooperative job',async t=>{
 const f=await fixture(t),g=await f.open({operations:[f.config.operations[0],{...f.config.operations[0],name:'next',businessKey:'synthetic:2'}]});let active=true;const seen=[];
 f.relay.behavior.before=operation=>seen.push(operation);f.relay.behavior.after=operation=>{if(operation==='checkpoint-begin')active=false};
 assert.equal((await g.run('job',args,{assertCurrent(){if(!active)throw Object.assign(Error('ACCESS_NOT_CURRENT'),{code:'ACCESS_NOT_CURRENT'})}})).status,'REFUSED');assert.deepEqual(seen,['checkpoint-begin']);
 f.relay.behavior.after=undefined;assert.equal((await g.run('next',args)).serviceState,'APPLIED');assert.deepEqual(seen.slice(1,3),['checkpoint-abort','checkpoint-begin']);
});

// The storage folder is shared by all jobs of a gateway: other files must not end a job, and too many of its own end it before anything is sent.
const fillStorage=(f,count,name)=>{for(let i=0;i<count;i++)writeFileSync(join(f.config.storage,name(i)),'{}',{mode:0o600});};
const reportName=(id,kind,i)=>(process.platform==='win32'?id.replaceAll(':','_'):id)+'.'+kind+'.'+i.toString(16).padStart(64,'0')+'.json';
test('with 4,096 other files in the storage folder a cooperative job runs, and its status, recovery and cancellation answer',async t=>{
 const f=await fixture(t),g=await f.open();fillStorage(f,4096,i=>'other-'+i+'.request.json');
 const first=await g.run('job',args);assert.equal(first.status,'RESPONSE_RETAINED',JSON.stringify(first));assert.equal(first.serviceState,'APPLIED');
 assert.equal(g.status('job').status,'RESPONSE_RETAINED');assert.equal((await g.recover('job')).status,'RECOVERED');assert.equal((await g.run('job',args)).status,'RECONCILIATION_ONLY');
 await f.owner.grant({id:'cancel',to:'bea',actions:['cancel-operation'],resources:[f.operationId],expiresAt:500});assert.equal((await g.cancel('job')).serviceState,'TOO_LATE');
 assert.equal(f.destination.inspect().effects.length,1);
});
test('a cooperative job with 17 report files of its own, or with 16, is refused before anything is admitted or sent',async t=>{
 for(const count of [17,16]){
  const f=await fixture(t),g=await f.open();fillStorage(f,count,i=>reportName(f.operationId,'status',i));
  const refused=await g.run('job',args);assert.equal(refused.status,'REFUSED',JSON.stringify(refused));assert.equal(refused.outcome,'Nothing was dispatched.');
  assert.equal(f.destination.inspect().effects.length,0);assert.deepEqual([f.relay.counts.prepare,f.relay.counts.commit],[0,0]);assert.equal(f.store.state().intentAdmissions.size,0);
 }
 const f=await fixture(t),g=await f.open();await g.run('job',args);await f.owner.grant({id:'cancel',to:'bea',actions:['cancel-operation'],resources:[f.operationId],expiresAt:500});
 fillStorage(f,16,i=>reportName(f.operationId,'cancel',i));const refused=await g.cancel('job');assert.equal(refused.cancellationRequestSent,undefined,JSON.stringify(refused));assert.equal(refused.status,'REFUSED');
 assert.equal(f.store.state().intentAdmissions.has(cancellationIdentity(f.local.domain,'synthetic:1')),false);assert.equal(g.status('job').status,'RESPONSE_RETAINED');
});
test('files of a job whose name only begins like this one do not count for it',async t=>{
 const f=await fixture(t),g=await f.open();fillStorage(f,20,i=>reportName(f.operationId+'0','status',i));fillStorage(f,20,i=>reportName(f.operationId,'status-old',i));
 assert.equal((await g.run('job',args)).status,'RESPONSE_RETAINED');assert.equal(g.status('job').status,'RESPONSE_RETAINED');assert.equal(f.destination.inspect().effects.length,1);
});
