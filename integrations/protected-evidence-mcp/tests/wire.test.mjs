import { preserveHistories } from './preserve.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,readdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';
import {Client} from '@modelcontextprotocol/client';
import {StdioClientTransport} from '@modelcontextprotocol/client/stdio';
import {createDemo} from '../setup.mjs';
const server=fileURLToPath(new URL('../server.mjs',import.meta.url));
async function setup(t){const root=mkdtempSync(join(tmpdir(),'irontrellis-mcp-wire-'));t.after(() => { preserveHistories(root); rmSync(root, {recursive:true,force:true}); });return await createDemo(join(root,'case'));}
async function connect(t,config,mode={pin:'2026-07-28'}){
 const client=new Client({name:'irontrellis-wire-test',version:'1'},{versionNegotiation:{mode}});
 const transport=new StdioClientTransport({command:process.execPath,args:[server,'--config',config],stderr:'pipe'});
 t.after(()=>client.close());await client.connect(transport);return client;
}
const call=(client,id='collection:42',extra={})=>client.callTool({name:'irontrellis_collect_evidence',arguments:{operationId:id,resource:'incident:42',...extra}});

test('official modern MCP client collects, retries and fences the still-live old server',async t=>{
 const {configFile,config,owner}=await setup(t),client=await connect(t,configFile);
 const listing=await client.listTools();assert.deepEqual(listing.tools.map(t=>t.name),['irontrellis_collect_evidence']);
 const first=await call(client);assert.equal(first.structuredContent.status,'RECORDED');assert.equal(first.structuredContent.packetVerified,true);
 const before=readFileSync(config.historyFile);const repeated=await call(client);assert.equal(repeated.structuredContent.status,'RECONCILIATION_ONLY');assert.deepEqual(readFileSync(config.historyFile),before);
 assert.equal(JSON.stringify(first).includes(config.inputDirectory),false);assert.equal(JSON.stringify(first).includes('runtime.key'),false);
 await owner.advanceEpoch({agent:'bea',from:1,to:2});const denied=await call(client,'obsolete:42');assert.equal(denied.isError,true);assert.equal(denied.structuredContent.reason,'RUNTIME_NOT_CURRENT');
 assert.equal((await client.listTools()).tools.length,1);assert.equal(readdirSync(config.outputDirectory).length,1);
});
test('legacy negotiation uses the same protected boundary',async t=>{
 const {configFile}=await setup(t),client=await connect(t,configFile,'legacy');assert.equal((await call(client)).structuredContent.status,'RECORDED');
});
test('MCP caller cannot substitute actor, paths, resource or arbitrary tool name',async t=>{
 const {configFile,config}=await setup(t),client=await connect(t,configFile),before=readFileSync(config.historyFile);
 for(const extra of [{actor:'operations'},{session:'other'},{inputDirectory:'/etc'},{resource:'other'}]){
  const result=await call(client,'refused',extra);assert.equal(result.isError,true);
 }
 await assert.rejects(client.callTool({name:'grant',arguments:{to:'bea'}}),{name:'ProtocolError',code:-32602,message:/Tool grant not found$/});
 await assert.rejects(client.callTool({name:'continuity_collect_evidence',arguments:{operationId:'legacy',resource:'incident:42'}}),{name:'ProtocolError',code:-32602,message:/Tool continuity_collect_evidence not found$/});
 assert.deepEqual(readFileSync(config.historyFile),before);assert.deepEqual(readdirSync(config.outputDirectory),[]);
});
test('current grant revocation denies a new wire call without copying anything',async t=>{
 const {configFile,config,owner}=await setup(t),client=await connect(t,configFile);await owner.revoke('collect');
 const denied=await call(client);assert.equal(denied.structuredContent.status,'DENIED');assert.deepEqual(readdirSync(config.outputDirectory),[]);
});
test('original JSON duplicate keys and overlarge frames terminate before any effect',async t=>{
 const {configFile,config}=await setup(t);
 for(const input of ['{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}\n','x'.repeat(17000)]){
  const child=spawn(process.execPath,[server,'--config',configFile],{stdio:['pipe','pipe','pipe']});let stderr='';child.stderr.on('data',b=>stderr+=b);child.stdin.on('error',()=>{});
  const exit=new Promise((accept,reject)=>{const timer=setTimeout(()=>{child.kill();reject(Error('wire refusal timeout'))},6000);child.on('exit',code=>{clearTimeout(timer);accept(code)})});
  child.stdin.end(input);assert.equal(await exit,2);assert.match(stderr,/INPUT_REFUSED/);
 }
 assert.deepEqual(readdirSync(config.outputDirectory),[]);
});
test('changed key cannot authenticate as the configured agent',async t=>{
 const {configFile,config}=await setup(t);
 const {generateKeyPair}=await import('@ramex-labs/irontrellis');writeFileSync(config.keyFile,generateKeyPair('ed25519','wrong').privateKey+'\n',{mode:0o600});
 // Pinned negotiation probes a sibling server, which refuses the configuration and exits before it answers.
 await assert.rejects(connect(t,configFile),{name:'SdkError',code:'ERA_NEGOTIATION_FAILED',message:/the connection closed during the server\/discover probe/});assert.deepEqual(readdirSync(config.outputDirectory),[]);
});
test('an incomplete frame reaches the actual deadline and leaves no effect',async t=>{
 // Sweep row (SWEEP-WALL-CLOCK.md), the same premise as NEXT-RELEASE 6d: an 8000 ms timer from spawn covered Node's start-up,
 // the configuration load AND the server's 5000 ms frame deadline (server.mjs:162). The clock now starts once the server is up:
 // it has answered an initialize request through the same guarded stdin. FRAME_DEADLINE_MS is the product promise
 // (server.mjs:162); EXIT_SLACK_MS and SERVER_UP_BOUND_MS are durations of the machine (a shared runner), not product promises.
 const FRAME_DEADLINE_MS=5000,EXIT_SLACK_MS=3000,SERVER_UP_BOUND_MS=60_000;
 const {configFile,config}=await setup(t);const child=spawn(process.execPath,[server,'--config',configFile],{stdio:['pipe','pipe','pipe']});let stderr='',stdout='';child.stderr.on('data',b=>stderr+=b);child.stdin.on('error',()=>{});
 const exited=new Promise(accept=>child.on('exit',code=>accept(code)));t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill();});
 const up=new Promise((accept,reject)=>{const timer=setTimeout(()=>reject(Error(`the server did not answer initialize within SERVER_UP_BOUND_MS (${SERVER_UP_BOUND_MS} ms); stderr: ${stderr}`)),SERVER_UP_BOUND_MS);
  child.stdout.on('data',b=>{stdout+=b;if(/"id":1\b/.test(stdout)){clearTimeout(timer);accept();}});exited.then(code=>{clearTimeout(timer);reject(Error(`the server exited (${code}) before answering initialize; stderr: ${stderr}`));});});
 child.stdin.write(JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'irontrellis-wire-test',version:'1'}}})+'\n');
 await up;
 const exit=new Promise((accept,reject)=>{const timer=setTimeout(()=>{child.kill();reject(Error(`frame deadline did not fire within FRAME_DEADLINE_MS + EXIT_SLACK_MS (${FRAME_DEADLINE_MS+EXIT_SLACK_MS} ms) of the incomplete frame, the server being up`))},FRAME_DEADLINE_MS+EXIT_SLACK_MS);exited.then(code=>{clearTimeout(timer);accept(code)})});
 child.stdin.write('{');assert.equal(await exit,2);assert.match(stderr,/FRAME_TIMEOUT/);assert.deepEqual(readdirSync(config.outputDirectory),[]);
});

test('format-2 launch configuration rejects segmented history and unknown legacy fields', async t => {
 const {configFile,config}=await setup(t);
 const {loadGateway}=await import('../config.mjs');
 for (const changed of [{...config,historyBinding:'forbidden'}, {...config,historyProfile:'continuity-segmented-local/1'}]) {
  writeFileSync(configFile,JSON.stringify(changed),{mode:0o600});
  assert.throws(()=>loadGateway(configFile),/CONFIG_UNAVAILABLE/);
 }
 assert.deepEqual(readdirSync(config.outputDirectory),[]);
});

// KNOWN-ISSUES 85, as in packages/mcp-evidence/test/repeat-unknown.test.mjs: an unresolved repeat must not look like success.
test('a repeat whose original outcome is still unknown is a tool error; a repeat of a submitted one is not',async t=>{
 const {InMemoryTransport}=await import('@modelcontextprotocol/client'),{createGatewayServer}=await import('../server.mjs');
 for(const [status,isError] of [['OUTCOME_UNKNOWN',true],['SUBMITTED',false]]){
  const [near,far]=InMemoryTransport.createLinkedPair(),client=new Client({name:'irontrellis-wire-test',version:'1'});
  const gateway=createGatewayServer({resource:'incident:42',async collect(){return {result:{status:'RECONCILIATION_ONLY',result:{status}},packet:{status:'PACKET_NOT_VERIFIED'}};}});
  await gateway.connect(far);await client.connect(near);t.after(async()=>{await client.close();await gateway.close();});
  const answer=await call(client);assert.equal(answer.isError,isError);
  assert.deepEqual([answer.structuredContent.status,answer.structuredContent.disposition],['RECONCILIATION_ONLY',status]);
 }
});
