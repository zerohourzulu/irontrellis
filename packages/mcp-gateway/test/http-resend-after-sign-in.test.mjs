// The access token ends while a tool call is being carried out; the MCP SDK's client has an auth provider that gets a new token.
// How many effects does one callTool have, by mode of the gateway, directly and through the router?
import "../../../scripts/test-runner-only.mjs"; import {test} from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync,mkdtempSync,rmSync,realpathSync} from 'node:fs';
import {join,delimiter} from 'node:path'; import {tmpdir} from 'node:os';
import {Client,StreamableHTTPClientTransport} from '@modelcontextprotocol/client';
import {fixture} from '../src/http-test-helpers.mjs'; import {tlsFixture} from '../src/http-test-tls.mjs'; import {createDemoCase} from '../dist/demo.js';
const onPath=name=>(process.env.PATH??'').split(delimiter).some(dir=>dir!==''&&['','.exe','.cmd','.bat'].some(ext=>existsSync(join(dir,name+ext))));
const NO_OPENSSL=process.platform==='win32'&&!onPath('openssl')?'needs the openssl program on PATH (the TLS fixture makes its certificates with it; Windows only)':false;
const count=dir=>{const p=join(dir,'tickets.calls.jsonl');return existsSync(p)?readFileSync(p,'utf8').trim().split('\n').filter(Boolean).length:0;};
async function run(t,{router,options,ends=true,withdrawn=false,signsIn=true,life,step}){
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'it-resend-'))),c=await createDemoCase(join(dir,'case'),options);
 const gateway={storage:join(c.directory,'records'),...c.config,local:c.local,connectorSigner:c.connectorSigner};let f,moved=false,renewed=0;
 const later=()=>{if(router)for(let i=0;i<(step??312000)/12000;i++)f.advance();else f.advance(step??301000);};
 const active=()=>{if(ends&&f&&!moved&&count(c.directory)>=1){moved=true;if(!withdrawn)later();}return !(withdrawn&&moved);};
 f=router?await tlsFixture(t,({backendOptions})=>{backendOptions.bindings[0].gateway=gateway;backendOptions.isActive=active;}):await fixture(t,({config})=>{config.bindings[0].gateway=gateway;config.isActive=active;});
 t.after(()=>rmSync(dir,{recursive:true,force:true})); // after the fixture's own clean-up, which still needs the folder
 const first=life===undefined?{}:{exp:Math.floor((router?f.backendOptions.now():f.clock())/1000)+life};let token=await f.token(first);const posts=[],url=new URL(router?f.resource:f.service.resourceUrl);
 const send=async(u,init)=>{let r;if(router){const h=Object.fromEntries(new Headers(init.headers));delete h.authorization;const a=await f.send({token,object:JSON.parse(init.body),rawBytes:Buffer.from(init.body),headers:h});r=new Response(a.text,{status:a.status,headers:Object.fromEntries(Object.entries(a.headers).filter(([k])=>!['connection','keep-alive','transfer-encoding','content-length'].includes(k)))});}else r=await fetch(u,init);
  const m=typeof init?.body==='string'?JSON.parse(init.body):{};posts.push([m.method,m.id,r.status]);return r;};
 const client=new Client({name:'c',version:'1'},{versionNegotiation:{mode:{pin:'2026-07-28'}}});t.after(()=>client.close().catch(()=>{}));
 await client.connect(new StreamableHTTPClientTransport(url,{authProvider:{token:async()=>token,...(signsIn?{onUnauthorized:async()=>{renewed++;token=await f.token();}}:{})},fetch:send}));
 const tools=(await client.listTools({cursor:''},{cacheMode:'refresh'})).tools,definition=tools.find(x=>/create.*ticket/.test(x.name));
 let answer;try{const a=await client.callTool({name:definition.name,arguments:{title:'Synthetic'}},{toolDefinition:definition});answer=JSON.stringify(a.structuredContent??a.content).slice(0,260);}catch(error){answer=error.name+': '+String(error.message).slice(0,200);}
 t.diagnostic(JSON.stringify({effects:count(c.directory),renewed,moved,calls:posts.filter(p=>p[0]==='tools/call'),answer}));return {effects:count(c.directory),moved,renewed,answer,calls:posts.filter(p=>p[0]==='tools/call').map(p=>p[2])};
}
// The gateway admits one changing call per 12 s and binding. RT2 moves the clock past the token's whole life (about 300 s); RT5 and RT6 use a token
// that has 4 s left, and a call that ends 5 s or 12 s after its start: below and at that limit.
for(const router of [false,true])for(const [mode,options] of [['exactly-once',{}],['per-call, not recorded',{mode:'per-call'}],['per-call, recorded',{mode:'per-call',recordCalls:true}]]){
 const name=(router?'router':'direct')+', '+mode,again=r=>{if(mode==='exactly-once')assert.match(r.answer,/RECONCILIATION_ONLY/,'the resend is recognised and not sent again; the stored result follows if the reply was kept');},skip=router&&NO_OPENSSL;
 test('RT1 '+name+', a token that lasts: one effect',{skip},async t=>{const r=await run(t,{router,options,ends:false});assert.equal(r.effects,1);assert.equal(r.renewed,0);});
 test('RT2 '+name+', the token ends after the effect, one callTool: one effect',{skip},async t=>{const r=await run(t,{router,options});assert.equal(r.moved,true);assert.equal(r.effects,1);again(r);});
 test('RT3 '+name+', the access is withdrawn after the effect, one callTool: one effect, no result shown',{skip},async t=>{const r=await run(t,{router,options,withdrawn:true});assert.equal(r.moved,true);assert.equal(r.effects,1);assert.doesNotMatch(r.answer,/upstreamResult|RESPONSE_RETAINED|FORWARDED/);});
 test('RT4 '+name+', the token ends after the effect, a client that does not sign in by itself: one effect, sent once',{skip},async t=>{const r=await run(t,{router,options,signsIn:false});assert.equal(r.moved,true);assert.equal(r.effects,1);assert.equal(r.calls.length,1);assert.doesNotMatch(r.answer,/upstreamResult/);});
 if(!router)test('RT5 '+name+', a token with 4 s left, the call ends after 5 s: one effect',async t=>{const r=await run(t,{router,options,life:4,step:5000});assert.equal(r.moved,true);assert.equal(r.effects,1);});
 test('RT6 '+name+', a token with 4 s left, the call ends after 12 s: one effect',{skip},async t=>{const r=await run(t,{router,options,life:4,step:12000});assert.equal(r.moved,true);assert.equal(r.effects,1);again(r);});
}
