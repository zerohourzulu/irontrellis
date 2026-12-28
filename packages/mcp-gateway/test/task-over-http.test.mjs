// The tasks of a cooperative binding beside ordinary calls for the same job, over the loopback server, as a client sees them.
import "../../../scripts/test-runner-only.mjs"; import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync,readdirSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {Client,StreamableHTTPClientTransport} from '@modelcontextprotocol/client';
import {setup} from '../../remote-tools/test/helpers.mjs';
import {lossyRelay} from '../src/cooperative-test-relay.mjs';
import {testIssuer} from '../src/http-test-helpers.mjs';
import {operationIdentity} from '../dist/gateway.js';
import {serveGatewayHttp} from '../dist/http.mjs';
import {TASKS_EXTENSION} from '../dist/tasks.mjs';
const A={title:'Synthetic job A'},B={title:'Synthetic job B'};
const meta={'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{extensions:{[TASKS_EXTENSION]:{}}}};
async function served(t){
 let close;t.after(()=>close?.()); // before the fixture removes its folder
 const f=await setup(t),relay=await lossyRelay(f.destination.url),storage=join(f.dir,'gateway'),tool=f.registry.tools[0];mkdirSync(storage,{mode:0o700});
 const operations=['job','next'].map((name,i)=>({name,tool:tool.id,businessKey:'synthetic:'+i,role:'operator',tenure:'shift:1'}));
 await f.owner.grant({id:'inspect',to:'bea',actions:['inspect-operation'],resources:[tool.resource],expiresAt:500});
 await f.owner.grant({id:'cancel',to:'bea',actions:['cancel-operation'],resources:operations.map(o=>operationIdentity(f.local.domain,o.businessKey)),expiresAt:500});
 const sign={};let clock=Date.now();const issuer=await testIssuer(()=>clock),clients=[];
 const service=await serveGatewayHttp({issuer:issuer.issuer,keys:issuer.keys,isActive:()=>true,now:()=>clock,bindings:[{id:'agent-a',subject:'alice',clientId:'example-client',kind:'cooperative',tasks:true,
  gateway:{local:{...f.local,async signHash(h){await sign.before?.();return f.local.signHash(h);}},storage,registry:{serviceId:f.registry.serviceId,account:f.registry.account,tools:f.registry.tools},destination:{url:relay.url,serviceId:f.serviceId,coordinatorPrivateKey:f.coordinator.privateKey,servicePublicKey:f.provider.publicKey},operations}}]});
 close=async()=>{await Promise.allSettled(clients.map(c=>c.close()));await service.close();await relay.close();};
 const token=()=>{clock+=12000;return issuer.issue(service.resourceUrl);};
 /** An ordinary tool call, by the SDK's own client. */
 async function call(name,args){
  const c=new Client({name:'client',version:'1'},{versionNegotiation:{mode:{pin:'2026-07-28'}}});clients.push(c);
  await c.connect(new StreamableHTTPClientTransport(new URL(service.resourceUrl),{requestInit:{headers:{Authorization:'Bearer '+await token()}}}));
  const {tools}=await c.listTools();return (await c.callTool({name,arguments:args},{toolDefinition:tools.find(x=>x.name===name)})).structuredContent;
 }
 async function request(method,params){
  const r=await fetch(service.resourceUrl,{method:'POST',headers:{'content-type':'application/json',accept:'application/json, text/event-stream',authorization:'Bearer '+await token(),
   'mcp-protocol-version':'2026-07-28','mcp-method':method,'mcp-name':params.taskId??params.name},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params:{...params,_meta:meta}})});
  assert.equal(r.status,200);return r.json();
 }
 const start=(name,args)=>request('tools/call',{name,arguments:args}),get=taskId=>request('tasks/get',{taskId}),cancel=taskId=>request('tasks/cancel',{taskId});
 /** Polls as a client does, until the task has ended or was refused. */
 async function poll(taskId){let r;for(let i=0;i<40;i++){r=await get(taskId);if(r.error||r.result.status!=='working')break;await new Promise(resolve=>setTimeout(resolve,50));}return r;}
 /** Holds the next signature of the gateway, or one operation of the relay, until release() is called; `reached` resolves when it waits there. */
 function hold(at,operation){let release,reach;const reached=new Promise(r=>{reach=r;}),free=new Promise(r=>{release=r;});at.before=o=>{if(o!==operation)return;reach();return free;};return {reached,release(){at.before=undefined;release();}};}
 const effects=()=>f.destination.inspect().effects.length,taskFiles=()=>readdirSync(storage).filter(n=>n.startsWith('irontrellis-task'));
 return {f,relay,sign,storage,call,start,get,cancel,poll,hold,effects,taskFiles};
}
const OTHER={outcome:'This job was already started with other arguments. The arguments of this task were not sent.'};
const refused=(r,message,data)=>assert.deepEqual(r,{jsonrpc:'2.0',id:1,error:{code:-32602,message,...(data?{data}:{})}});
test('a task with other arguments for a job that an ordinary call made is a conflict, and never shows the result of that call',{timeout:120000},async t=>{
 const s=await served(t),first=await s.call('job',A);assert.equal(first.serviceState,'APPLIED');
 refused(await s.start('job',B),'OPERATION_CONFLICT',OTHER);assert.deepEqual(s.taskFiles(),[],'nothing is saved for it');
 const started=await s.start('job',A),end=(await s.poll(started.result.taskId)).result;
 assert.equal(end.status,'completed');assert.equal(end.result.isError,false);assert.deepEqual(end.result.structuredContent.serviceReport,first.serviceReport,'a task with the arguments of the call finds its result');
 refused(await s.start('job',B),'OPERATION_CONFLICT');assert.equal(s.effects(),1);
});
test('a task that an earlier edition saved with other arguments shows no result of the ordinary call, before or after a false end, and does not cancel it',{timeout:120000},async t=>{
 const s=await served(t);s.relay.behavior.dropBefore='commit';assert.equal((await s.call('job',A)).status,'OUTCOME_UNKNOWN');
 const id=(await s.start('job',A)).result.taskId,saved=join(s.storage,s.taskFiles().find(n=>n.endsWith('.request.json')));
 writeFileSync(saved,JSON.stringify({...JSON.parse(readFileSync(saved,'utf8')),arguments:B}));
 for(const again of [()=>s.get(id),()=>s.cancel(id),()=>s.start('job',B)])refused(await again(),'OPERATION_CONFLICT',OTHER);
 assert.equal(s.relay.counts.cancel,0);assert.equal((await s.call('irontrellis_recover',{job:'job'})).serviceState,'PENDING','the job of the ordinary call goes on');
 const done=await served(t);await done.call('job',A);const other=(await done.start('job',A)).result.taskId;assert.equal((await done.poll(other)).result.status,'completed');
 const marker=join(done.storage,done.taskFiles().find(n=>n.endsWith('.request.json')));writeFileSync(marker,JSON.stringify({...JSON.parse(readFileSync(marker,'utf8')),arguments:B}));
 refused(await done.get(other),'OPERATION_CONFLICT',OTHER);
});
test('a task that meets a busy gateway is refused as BUSY with nothing saved, and the same request starts it later',{timeout:120000},async t=>{
 const s=await served(t);await s.call('job',A);
 const held=s.hold(s.relay.behavior,'status'),recovery=s.call('irontrellis_recover',{job:'job'});await held.reached;
 refused(await s.start('next',A),'BUSY');assert.deepEqual(s.taskFiles(),[]);held.release();assert.equal((await recovery).status,'RECOVERED');assert.equal(s.effects(),1);
 const end=await s.poll((await s.start('next',A)).result.taskId);assert.equal(end.result.status,'completed',JSON.stringify(end));assert.equal(end.result.result.isError,false);assert.equal(s.effects(),2);
});
test('a cancellation confirmed before the job was admitted holds for a later ordinary call',{timeout:120000},async t=>{
 const s=await served(t),held=s.hold(s.sign),id=(await s.start('job',A)).result.taskId;await held.reached;await s.cancel(id);held.release();
 assert.equal((await s.poll(id)).result.status,'cancelled');
 const later=await s.call('job',A);assert.equal(later.status,'REFUSED',JSON.stringify(later));assert.equal(later.reason,'OPERATION_CONFLICT');assert.equal(later.outcome,'Nothing was dispatched.');assert.equal(later.mayHaveCommitted,false);assert.match(later.nextStep,/cancelled before the job started/);
 assert.equal(s.effects(),0);assert.equal((await s.poll(id)).result.status,'cancelled','the task still shows its end');
 assert.equal((await s.call('next',A)).serviceState,'APPLIED','another job is not touched');
});
test('a cancellation confirmed while an ordinary call is on its way to the admission stops that call',{timeout:120000},async t=>{
 const s=await served(t);s.sign.before=()=>{throw Error('no signature');};const id=(await s.start('job',A)).result.taskId;await s.poll(id);s.sign.before=undefined;
 rmSync(join(s.storage,s.taskFiles().find(n=>n.endsWith('.terminal.json')))); // as a program that stopped before the admission leaves it
 assert.equal((await s.get(id)).result.status,'working');
 const held=s.hold(s.sign),call=s.call('job',A);await held.reached;await s.cancel(id);assert.equal((await s.get(id)).result.status,'cancelled');held.release();
 const answer=await call;assert.equal(answer.status,'REFUSED',JSON.stringify(answer));assert.equal(s.effects(),0);assert.equal((await s.get(id)).result.status,'cancelled');
});
