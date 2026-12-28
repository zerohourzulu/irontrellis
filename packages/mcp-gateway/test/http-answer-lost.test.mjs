// S1 of the reading of the network packages: once the router has sent a request on, a late, broken or unusable answer of the backend
// says 504 or 502 and "outcome_unknown", never 400: the call may have been carried out, and a client reads 400 as "refused, not done".
import "../../../scripts/test-runner-only.mjs"; import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {createServer as createHttpServer} from 'node:http';
import {existsSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,delimiter} from 'node:path';
import {tlsFixture,message} from '../src/http-test-tls.mjs';
import {Client,StreamableHTTPClientTransport} from '@modelcontextprotocol/client';
import {PerRequestHTTPServerTransport} from '@modelcontextprotocol/server';
import {subscribe,unsubscribe} from 'node:diagnostics_channel';
import {createDemoCase} from '../dist/demo.js';
import {fixture,testIssuer} from '../src/http-test-helpers.mjs';
import {setup} from '../../remote-tools/test/helpers.mjs';
import {serveGatewayHttp} from '../dist/http.mjs';
import {nothingDispatched} from '../dist/operator-refusals.js';
import {TASKS_EXTENSION} from '../dist/tasks.mjs';
import {ownStore,storeLinesOf} from './support/f25-store.mjs';
import * as common from '../dist/http-common.mjs';
const onPath=name=>(process.env.PATH??'').split(delimiter).some(dir=>dir!==''&&['','.exe','.cmd','.bat'].some(ext=>existsSync(join(dir,name+ext))));
const NO_OPENSSL=process.platform==='win32'&&!onPath('openssl')?'needs the openssl program on PATH (the TLS fixture makes its certificates with it; Windows only)':false;
const INNER='inner-detail-canary';
const call=message('tools/call',{name:'create_incident_ticket',arguments:{title:'Synthetic lost answer'}});
/** A backend with the pinned certificate that takes the whole request, counts it as carried out, and then answers as told. */
async function backend(f,t){
 const state={done:0,answer:null},server=createServer({...f.tls.backend,ca:f.tls.ca,requestCert:true,minVersion:'TLSv1.3'},async(req,res)=>{
  res.on('error',()=>{});try{for await(const _ of req);}catch{return;}state.done++;state.answer(res,req);});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 f.onCleanup(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
 state.route={url:`https://127.0.0.1:${server.address().port}/mcp`,servername:'localhost',peerFingerprint:f.tls.backend.fingerprint};
 await f.restartRouter({bindings:[{...f.binding,backend:state.route}]});
 return state;
}
function assertUnknown(r,status,label){
 assert.equal(r.status,status,label+': '+r.text);
 const body=r.json();assert.deepEqual(Object.keys(body),['error','message'],label);assert.equal(body.error,'outcome_unknown',label);
 assert.match(body.message,/unknown whether it was carried out/,label);assert.match(body.message,/Look it up before you send it again/,label);
 const shown=r.text+JSON.stringify(r.headers);
 for(const inner of [INNER,'PRIVATE_','RESPONSE_LIMIT','ECONNRESET','ANSWER_LOST','127.0.0.1'])assert.equal(shown.includes(inner),false,label+': shows '+inner);
}
test('an unusable answer after the request was sent is 502 and outcome_unknown, with nothing of the inside',{skip:NO_OPENSSL,timeout:120000},async t=>{
 const f=await tlsFixture(t),state=await backend(f,t),token=await f.token();
 const cases={
  'another content type':res=>{res.writeHead(200,{'content-type':'text/html'});res.end(INNER);},
  'no content type':res=>{res.writeHead(500);res.end(INNER);},
  'an encoded body':res=>{res.writeHead(200,{'content-type':'application/json','content-encoding':'gzip'});res.end(INNER);},
  'an answer over the limit':res=>{res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(INNER.repeat(20000)));},
  'no answer, connection closed':res=>res.destroy(),
  'an answer cut off':res=>{res.writeHead(200,{'content-type':'application/json','content-length':'5000','x-inner':INNER});res.write('{"a":"'+INNER);setTimeout(()=>res.destroy(),50);},
 };
 let sent=0;
 for(const [label,answer] of Object.entries(cases)){
  state.answer=answer;const r=await f.send({token,object:call});assert.equal(state.done,++sent,label+': the backend had the request once');assertUnknown(r,502,label);f.advance();
 }
});
test('a backend that does not answer, or stops within its answer, is 504 and outcome_unknown after the 30 seconds',{skip:NO_OPENSSL,timeout:120000},async t=>{
 const f=await tlsFixture(t),state=await backend(f,t),token=await f.token();
 state.answer=(res,req)=>{if(req.headers['mcp-method']==='tools/call')return;res.writeHead(200,{'content-type':'application/json'});res.write('{"a":"'+INNER);};
 const [silent,stalled]=await Promise.all([f.send({token,object:call}),f.send({token})]);
 assert.equal(state.done,2);assertUnknown(silent,504,'no answer');assertUnknown(stalled,504,'half an answer');
});
test('a request that never went out is still a plain 400, and a withdrawn access still a 401',{skip:NO_OPENSSL,timeout:120000},async t=>{
 const f=await tlsFixture(t),state=await backend(f,t),token=await f.token();
 state.answer=res=>{f.denyRouter();res.writeHead(200,{'content-type':'application/json','irontrellis-resend':'recognised'});res.end(JSON.stringify(INNER));};
 const withdrawn=await f.send({token,object:call});assert.equal(withdrawn.status,401,withdrawn.text);assert.equal(withdrawn.text.includes(INNER),false);assert.equal(state.done,1);
 const other=await tlsFixture(t),otherToken=await other.token();await other.backend.close();
 const refused=await other.send({token:otherToken,object:call});assert.equal(refused.status,400,refused.text);assert.deepEqual(refused.json(),{error:'invalid_request'});
});
test('the listener itself: an answer over the limit is 502 and outcome_unknown, and is counted as that',{timeout:60000},async t=>{
 const counted=[],transport=common.listener(async()=>({response:common.json(200,INNER.repeat(20000))}),()=>'',{add:code=>counted.push(code)});
 const server=createHttpServer(common.serverOptions,transport.request);await common.listen(server);t.after(()=>common.stop(server));
 const r=await fetch(`http://127.0.0.1:${server.address().port}/mcp`,{method:'POST',body:'{}'}),text=await r.text();
 assertUnknown({status:r.status,text,headers:Object.fromEntries(r.headers),json:()=>JSON.parse(text)},502,'over the limit');
 for(let i=0;i<50&&!counted.length;i++)await new Promise(resolve=>setTimeout(resolve,10));
 assert.deepEqual(counted,['OUTCOME_UNKNOWN']);
});
// The agent's standing (its session, its epoch, the history's clock), as the backend and the loopback server check it. The fixture's
// host clock says 0 once it has ended, which the check answers as it answers a retired session.
const RESULT=/RESPONSE_RETAINED|RECONCILIATION_ONLY|Synthetic|structuredContent/;
function standing(local){const state={ended:false,signing:null};return {state,local:{...local,now:()=>state.ended?0:local.now(),async signHash(h){state.signing?.();return local.signHash(h);}}};}
async function served(t){
 let s;const f=await fixture(t,({config})=>{const gateway=config.bindings[0].gateway;s=standing(gateway.local);gateway.local=s.local;const connector=gateway.connectorSigner;gateway.connectorSigner={...connector,async signHash(h){s.state.signing?.();return connector.signHash(h);}};});
 const token=await f.token(),headers={'mcp-protocol-version':'2026-07-28','mcp-method':'tools/call','mcp-name':'create_incident_ticket'};
 const send=async(object=call)=>{const r=await f.raw(token,{headers:{...headers,'mcp-method':object.method,'mcp-name':object.params.name??''},body:JSON.stringify(object)}),text=await r.text();return {status:r.status,text,headers:Object.fromEntries(r.headers),json:()=>JSON.parse(text)};};
 return {f,state:s.state,send};
}
async function made(count){for(let i=0;i<500&&!count();i++)await new Promise(resolve=>setTimeout(resolve,10));assert.equal(count(),1,'the call was made');}
function assertRefused(r,label){assert.equal(r.status,400,label+': '+r.text);assert.deepEqual(r.json(),{error:'invalid_request'},label);}
test('loopback: a standing that ends after the call was made is 502 and outcome_unknown, the result withheld, and is counted as that',{timeout:120000},async t=>{
 const home=ownStore(realpathSync(mkdtempSync(join(tmpdir(),'answer-lost-home-')))),saved=process.env.IRONTRELLIS_HOME;process.env.IRONTRELLIS_HOME=home;
 t.after(()=>{if(saved===undefined)delete process.env.IRONTRELLIS_HOME;else process.env.IRONTRELLIS_HOME=saved;rmSync(home,{recursive:true,force:true});});
 const {f,state,send}=await served(t);writeFileSync(join(f.cases[0].directory,'tickets.control.json'),JSON.stringify({delay:300}),{mode:0o600});
 const pending=send();await made(()=>f.count(0));state.ended=true;const r=await pending;
 assertUnknown(r,502,'after the call');assert.doesNotMatch(r.text.replace('Synthetic lost',''),RESULT);
 f.advance();assertRefused(await send(),'the next call, the standing already ended');assert.equal(f.count(0),1);
 await f.service.close();
 assert.deepEqual(storeLinesOf(home).filter(l=>l.kind==='refusal-count').map(l=>[l.body.count,l.body.codes]),[[2,{OUTCOME_UNKNOWN:1,INVALID_REQUEST:1}]]);
});
test('loopback: a standing that ends before the call is made is still a plain 400, also when it ends while the gateway signs',{timeout:120000},async t=>{
 const {f,state,send}=await served(t);state.signing=()=>{state.ended=true;};
 assertRefused(await send(),'while the admission is signed');assert.equal(f.count(0),0);
 const other=await served(t);await other.f.cases[0].owner.revoke('write');let signed=0;other.state.signing=()=>{signed++;other.state.ended=true;};
 assertRefused(await other.send(),'while a denial is signed');assert.equal(signed,1);assert.equal(other.f.count(0),0);
});
test('loopback: wherever the standing ends once a made call is asked for again, no plain refusal follows the first outcome_unknown',{timeout:240000},async t=>{
 const {f,state,send}=await served(t);const first=await send();assert.equal(first.status,200,first.text);assert.equal(f.count(0),1);
 const seen=[];
 for(let k=1;k<=200&&seen.at(-1)!==200;k++){
  let n=0;f.advance();state.ended=false;f.setPolicy(()=>{if(++n>=k)state.ended=true;return true;});
  const r=await send();seen.push(r.status);if(r.status===502)assertUnknown(r,502,'check '+k);else if(r.status===400)assertRefused(r,'check '+k);
 }
 t.diagnostic(seen.join(' '));assert.match(seen.join(' '),/^(400 )+(502 )+200$/);assert.equal(f.count(0),1,'nothing was sent again');
});
test('loopback: a list of tools makes no call, so a standing that ends within it is a plain 400 throughout',{timeout:240000},async t=>{
 const {f,state,send}=await served(t),seen=[];
 for(let k=1;k<=200&&seen.at(-1)!==200;k++){
  let n=0;f.advance();state.ended=false;f.setPolicy(()=>{if(++n>=k)state.ended=true;return true;});
  const r=await send(message());seen.push(r.status);if(r.status!==200)assertRefused(r,'check '+k);
 }
 t.diagnostic(seen.join(' '));assert.match(seen.join(' '),/^(400 ){4,}200$/);
});
async function cooperative(t,watch,check){
 const f=await setup(t),tool=f.registry.tools[0],storage=join(f.dir,'gateway');mkdirSync(storage,{mode:0o700});
 let clock=Date.now();const issuer=await testIssuer(()=>clock),s=standing(f.local);
 await f.owner.grant({id:'inspect',to:'bea',actions:['inspect-operation'],resources:[tool.resource],expiresAt:500});
 const gateway={local:s.local,storage,registry:{serviceId:f.registry.serviceId,account:f.registry.account,tools:f.registry.tools},destination:{url:f.destination.url,serviceId:f.serviceId,coordinatorPrivateKey:f.coordinator.privateKey,servicePublicKey:f.provider.publicKey},operations:[{name:'job',tool:tool.id,businessKey:'synthetic:1',role:'operator',tenure:'shift:1'}]};
 const service=await serveGatewayHttp({issuer:issuer.issuer,keys:issuer.keys,now:()=>clock,isActive:()=>{watch(s.state,storage);return true;},bindings:[{id:'agent-a',subject:'alice',clientId:'example-client',kind:'cooperative',tasks:true,gateway}]});
 const send=async object=>{
  clock+=12000;const r=await fetch(service.resourceUrl,{method:'POST',body:JSON.stringify(object),headers:{'content-type':'application/json',accept:'application/json, text/event-stream',authorization:'Bearer '+await issuer.issue(service.resourceUrl),'mcp-protocol-version':'2026-07-28','mcp-method':object.method,'mcp-name':object.params.name}}),text=await r.text();
  return {status:r.status,text,headers:Object.fromEntries(r.headers),json:()=>JSON.parse(text)};
 };
 // Closed here and not in a hook: the case's folder, with the gateway's lease in it, is removed by the first hook.
 try{await check({f,state:s.state,storage,send});}finally{await service.close();}
}
const job=()=>message('tools/call',{name:'job',arguments:{title:'Synthetic gateway job'}});
test('loopback: a standing that ends once a task was accepted is 502 and outcome_unknown',{timeout:120000},async t=>{
 const accepted=storage=>readdirSync(storage).some(name=>name.startsWith('irontrellis-task')&&name.endsWith('.request.json'));
 await cooperative(t,(state,storage)=>{if(accepted(storage))state.ended=true;},async({storage,send})=>{
  const task=job();task.params._meta['io.modelcontextprotocol/clientCapabilities']={extensions:{[TASKS_EXTENSION]:{}}};
  const r=await send(task);assert.equal(accepted(storage),true,r.text);assertUnknown(r,502,'after the task was accepted');
 });
});
test('loopback: a standing that ends while a job is recovered never becomes a plain refusal once the recovery has begun',{timeout:240000},async t=>{
 let n=0,k=Infinity;const seen=[];
 await cooperative(t,state=>{if(++n>=k)state.ended=true;},async({f,state,send})=>{
  const first=await send(job());assert.equal(first.status,200,first.text);assert.equal(f.destination.inspect().effects.length,1);
  for(k=1;k<=200&&seen.at(-1)!==200;k++){
   n=0;state.ended=false;const r=await send(message('tools/call',{name:'irontrellis_recover',arguments:{job:'job'}}));
   seen.push(r.status);if(r.status===502)assertUnknown(r,502,'check '+k);else if(r.status===400)assertRefused(r,'check '+k);
  }
  t.diagnostic(seen.join(' '));assert.match(seen.join(' '),/^(400 )+(502 )+200$/);assert.equal(f.destination.inspect().effects.length,1);
 });
});
test('a token that ends after the call was made keeps its 401 in the loopback server, the backend and the router, the result withheld',{skip:NO_OPENSSL,timeout:120000},async t=>{
 const slow=directory=>writeFileSync(join(directory,'tickets.control.json'),JSON.stringify({delay:300}),{mode:0o600});
 const assertEnded=(r,label)=>{assert.equal(r.status,401,label+': '+r.text);assert.deepEqual(r.json(),{error:'invalid_token'},label);assert.match(r.headers['www-authenticate'],/error="invalid_token"/,label);};
 const {f,send}=await served(t);slow(f.cases[0].directory);
 const pending=send();await made(()=>f.count(0));f.advance(400000);assertEnded(await pending,'loopback, the token expired');assert.equal(f.count(0),1);
 for(const [label,end] of [['backend','denyBackend'],['router','denyRouter']]){
  const two=await tlsFixture(t);slow(two.f.directory);const calls=join(two.f.directory,'tickets.calls.jsonl'),count=()=>existsSync(calls)?readFileSync(calls,'utf8').trim().split('\n').length:0;
  const answer=two.send({token:await two.token(),object:call});await made(count);two[end]();assertEnded(await answer,label);assert.equal(count(),1);
 }
});
test('two hops: a standing that ends in the backend after the call was made reaches the client as 502 and outcome_unknown',{skip:NO_OPENSSL,timeout:120000},async t=>{
 let s;const f=await tlsFixture(t,({backendOptions})=>{const gateway=backendOptions.bindings[0].gateway;s=standing(gateway.local);gateway.local=s.local;});
 writeFileSync(join(f.f.directory,'tickets.control.json'),JSON.stringify({delay:300}),{mode:0o600});
 const token=await f.token(),calls=join(f.f.directory,'tickets.calls.jsonl'),count=()=>existsSync(calls)?readFileSync(calls,'utf8').trim().split('\n').length:0;
 const pending=f.send({token,object:call});await made(count);s.state.ended=true;const r=await pending;
 assertUnknown(r,502,'after the call');assert.doesNotMatch(r.text,RESULT);
 f.advance();assertRefused(await f.send({token,object:call}),'the next call, the standing already ended');assert.equal(count(),1);
});
test('only a denial, or a refusal that states no possible effect, counts as "nothing was sent on"',()=>{
 for(const [value,expected] of [[{status:'DENIED',reason:'CORE_POLICY'},true],[{status:'REFUSED',outcome:'Nothing was dispatched.'},true],[{status:'REFUSED',reason:'UNKNOWN_TOOL'},true],
  [{status:'REFUSED',reason:'RESPONSE_LIMIT',outcome:'This call may have been committed.'},false],[{status:'REFUSED',mayHaveCommitted:true},false],[{status:'REFUSED',outcome:'The change was recorded.'},false],
  [{status:'OUTCOME_UNKNOWN'},false],[{status:'FORWARDED'},false],[{status:'RESPONSE_RETAINED'},false],[{status:'BUSY'},false],[null,false],[undefined,false]])assert.equal(nothingDispatched(value),expected,JSON.stringify(value));
});
// An access that ends after the call was made. A client takes 401 as the order to sign in and send the same call again, so 401 is given only
// where the gateway recognises the call when it comes again (exactly-once). Before the call was made it is 401 in every mode.
const MODES=[['exactly-once',{}],['per-call, not recorded',{mode:'per-call'}],['per-call, recorded',{mode:'per-call',recordCalls:true}]];
const MARK='irontrellis-resend';
async function place(t,router,options){
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'answer-access-'))),c=await createDemoCase(join(dir,'case'),options);
 const gateway={storage:join(c.directory,'records'),...c.config,local:c.local,connectorSigner:c.connectorSigner},hooks={backend:()=>true,router:()=>true};
 const f=router?await tlsFixture(t,({backendOptions})=>{backendOptions.bindings[0].gateway=gateway;backendOptions.isActive=()=>hooks.backend();}):await fixture(t,({config})=>{config.bindings[0].gateway=gateway;config.isActive=()=>hooks.backend();});
 t.after(()=>rmSync(dir,{recursive:true,force:true})); // after the fixture's own clean-up, which still needs the folder
 if(router)await f.restartRouter({isActive:()=>hooks.router()});
 const calls=join(c.directory,'tickets.calls.jsonl');
 return {f,hooks,directory:c.directory,count:()=>existsSync(calls)?readFileSync(calls,'utf8').trim().split('\n').length:0,close:()=>f.service.close(),
  later(){if(router)for(let i=0;i<26;i++)f.advance();else f.advance(312000);},
  // Every call moves the clock by at least 12 seconds first, so that no answer comes from the limit on changing calls.
  async send(headers={}){
   f.advance();const token=await f.token();let r;
   if(router)r=await f.send({token,object:call,headers});
   else{const a=await f.raw(token,{headers:{'mcp-protocol-version':'2026-07-28','mcp-method':'tools/call','mcp-name':'create_incident_ticket',...headers},body:JSON.stringify(call)}),text=await a.text();r={status:a.status,text,headers:Object.fromEntries(a.headers),json:()=>JSON.parse(text)};}
   assert.equal(MARK in r.headers,false,'the mark of the private hop never reaches a client');return r;
  }};
}
function assertEnded(r,label){assert.equal(r.status,401,label+': '+r.text);assert.deepEqual(r.json(),{error:'invalid_token'},label);assert.match(r.headers['www-authenticate'],/error="invalid_token"/,label);}
for(const router of [false,true])for(const [mode,options] of MODES){
 const name=(router?'two hops':'loopback')+', '+mode,recognised=mode==='exactly-once',skip=router&&NO_OPENSSL;
 test(name+': an access that ends after the call was made is '+(recognised?'401':'502 and outcome_unknown, never 401')+', and the provider was reached once',{skip,timeout:240000},async t=>{
  const lasting=await place(t,router,options),answer=await lasting.send();assert.equal(answer.status,200,answer.text);assert.match(answer.text,recognised?/RESPONSE_RETAINED/:/FORWARDED/);assert.equal(lasting.count(),1);
  for(const [end,where] of [['the token expires'],['the access is withdrawn','backend'],...(router?[['the access is withdrawn','router']]:[])]){
   const p=await place(t,router,options);let moved=false;
   if(where===undefined)p.hooks.backend=()=>{if(!moved&&p.count()>=1){moved=true;p.later();}return true;};else p.hooks[where]=()=>p.count()===0;
   const r=await p.send(),label=end+' '+(where??'');assert.equal(p.count(),1,label);
   if(recognised)assertEnded(r,label);else assertUnknown(r,502,label);
   assert.doesNotMatch(r.text,/RESPONSE_RETAINED|FORWARDED|structuredContent/,label);
   if(recognised){p.hooks.backend=p.hooks.router=()=>true;const again=await p.send();assert.equal(again.status,200,again.text);assert.match(again.text,/RECONCILIATION_ONLY/);assert.equal(p.count(),1,label+': sent again');}
  }
 });
 test(name+': at every check of the access, 401 '+(recognised?'also once the call was made':'only while the provider was not reached'),{skip,timeout:480000},async t=>{
  const p=await place(t,router,options),seen=[],made=[];let n=0,k=Infinity;p.hooks.backend=p.hooks.router=()=>++n<k;
  if(recognised)assert.equal((await p.send()).status,200);
  for(k=1;k<=200&&seen.at(-1)!==200;k++){
   n=0;const before=p.count(),r=await p.send(),reached=p.count()-before;seen.push(r.status);
   if(r.status===401){assertEnded(r,'check '+k);assert.equal(reached,0,'401 at check '+k+', and the provider was reached');}
   else if(r.status===502){assertUnknown(r,502,'check '+k);made.push(reached);}else assert.equal(r.status,200,r.text);
  }
  t.diagnostic(seen.join(' '));assert.match(seen.join(' '),recognised?/^(401 )+200$/:/^(401 )+(502 )+200$/);
  // A recorded call that was admitted and not yet sent: the gateway itself says that its outcome is unknown, and the answer says no more.
  if(!recognised)assert.match(made.join(''),options.recordCalls?/^0*1+$/:/^1+$/);
 });
}
test('loopback, per-call: the hourly count names an access that ended after the call OUTCOME_UNKNOWN, one that ended before it ACCESS_NOT_CURRENT',{timeout:120000},async t=>{
 const home=ownStore(realpathSync(mkdtempSync(join(tmpdir(),'answer-lost-home-')))),saved=process.env.IRONTRELLIS_HOME;process.env.IRONTRELLIS_HOME=home;
 t.after(()=>{if(saved===undefined)delete process.env.IRONTRELLIS_HOME;else process.env.IRONTRELLIS_HOME=saved;rmSync(home,{recursive:true,force:true});});
 const p=await place(t,false,{mode:'per-call'});p.hooks.backend=()=>p.count()===0;
 assertUnknown(await p.send(),502,'after the call');assertEnded(await p.send(),'before the call');assert.equal(p.count(),1);await p.close();
 assert.deepEqual(storeLinesOf(home).filter(l=>l.kind==='refusal-count').map(l=>[l.body.count,l.body.codes]),[[2,{OUTCOME_UNKNOWN:1,ACCESS_NOT_CURRENT:1}]]);
});
test('router: only the exact mark of its own backend makes a 401; an older backend without it, an unclear one or a client that forges it do not',{skip:NO_OPENSSL,timeout:240000},async t=>{
 const f=await tlsFixture(t),state=await backend(f,t);let active=true,got;
 await f.restartRouter({bindings:[{...f.binding,backend:state.route}],isActive:()=>active});
 const ok={'content-type':'application/json'},challenge={...ok,'www-authenticate':'Bearer error="invalid_token"'};
 const own=(status,headers)=>(res,req)=>{got=req.headers[MARK];res.writeHead(status,headers);res.end(JSON.stringify({error:'invalid_token'}));};
 const ends=headers=>(res,req)=>{active=false;own(200,headers)(res,req);};
 const send=async(answer,headers={})=>{active=true;state.answer=answer;f.advance();const r=await f.send({token:await f.token(),object:call,headers});assert.equal(MARK in r.headers,false);return r;};
 for(const [label,mark] of [['no mark',{}],['another word',{[MARK]:'yes'}],['an empty mark',{[MARK]:''}],['the mark twice',{[MARK]:['recognised','recognised']}],['other letters',{[MARK]:'Recognised'}]]){
  assertUnknown(await send(ends({...ok,...mark})),502,label+', the access ends at the router');
  assertUnknown(await send(own(401,{...challenge,...mark})),502,label+', the backend says 401');
 }
 assertUnknown(await send(own(403,challenge)),502,'a challenge under another status');assertUnknown(await send(own(401,ok)),502,'a 401 without a challenge');
 for(const answer of [ends(ok),own(401,challenge)]){assertUnknown(await send(answer,{[MARK]:'recognised'}),502,'the client forges the mark');assert.equal(got,undefined,'the forged mark is not sent on');}
 assertEnded(await send(ends({...ok,[MARK]:'recognised'})),'marked, the access ends at the router');
 const passed=await send(own(401,{...challenge,[MARK]:'recognised'}));assert.equal(passed.status,401);assert.equal(passed.headers['www-authenticate'],challenge['www-authenticate']);
 assert.equal((await send(own(200,ok))).status,200,'an answer without the mark passes while the access lasts');
});
test('the listener itself: an answer that breaks off while it is read is outcome_unknown, and is not marked',{timeout:60000},async t=>{
 const broken=()=>new Response(new ReadableStream({pull(controller){controller.error(new Error(INNER));}}),{headers:{'content-type':'application/json'}});
 const transport=common.listener(async()=>({response:broken()}),()=>'',undefined,{mark:true}),server=createHttpServer(common.serverOptions,transport.request);await common.listen(server);t.after(()=>common.stop(server));
 const r=await fetch(`http://127.0.0.1:${server.address().port}/mcp`,{method:'POST',body:'{}'}),text=await r.text();
 assertUnknown({status:r.status,text,headers:Object.fromEntries(r.headers),json:()=>JSON.parse(text)},502,'broken off');assert.equal(r.headers.get(MARK),null);
});
// Two answers that this gateway does not turn into outcome_unknown, written down as they are today, and what the MCP SDK's client makes of them. It
// has an auth provider that signs in again, and per-call is the mode in which a call that comes again reaches the provider again. What goes out is
// counted where Node's fetch writes a request, so a resend by the client and one by fetch both count.
async function sdkClient(t,p,signIn=()=>{}){
 const out={written:0,created:0,refused:0,answers:[]},isCall=headers=>/mcp-method: *tools\/call/i.test(String(headers)),flat=h=>typeof h==='string'?h:Array.isArray(h)?h.reduce((s,x,i)=>s+x+(i%2?'\r\n':': '),''):'';
 const watch={'undici:client:sendHeaders':m=>{if(isCall(m.headers))out.written++;},'undici:request:create':m=>{if(isCall(flat(m.request.headers)))out.created++;},'undici:client:connectError':()=>{out.refused++;}};
 for(const [name,seen] of Object.entries(watch)){subscribe(name,seen);t.after(()=>unsubscribe(name,seen));}
 p.f.advance();let token=await p.f.token();const client=new Client({name:'sdk-client',version:'1'},{versionNegotiation:{mode:{pin:'2026-07-28'}}});t.after(()=>client.close().catch(()=>{}));
 await client.connect(new StreamableHTTPClientTransport(new URL(p.f.service.resourceUrl),{authProvider:{token:async()=>token,onUnauthorized:async()=>{signIn();p.f.advance();token=await p.f.token();}},
  fetch:async(url,init)=>{const r=await fetch(url,init);if(isCall('mcp-method: '+new Headers(init.headers).get('mcp-method')))out.answers.push({status:r.status,text:await r.clone().text()});return r;}}));
 const definition=(await client.listTools({cursor:''},{cacheMode:'refresh'})).tools.find(x=>x.name==='create_incident_ticket');p.f.advance();
 out.call=()=>client.callTool({name:definition.name,arguments:call.params.arguments},{toolDefinition:definition}).then(()=>null,error=>error);
 out.settled=async()=>{await new Promise(resolve=>setTimeout(resolve,1000));return {written:out.written,created:out.created,refused:out.refused,effects:p.count()};};return out;
}
test('loopback, per-call: a 500 or 499 that the MCP library makes after the call goes out as it is; the MCP client does not send the call again on it',{timeout:240000},async t=>{
 const control=await place(t,false,{mode:'per-call'}),signs=await sdkClient(t,control,()=>{control.hooks.backend=()=>true;});control.hooks.backend=()=>false;
 assert.equal(await signs.call(),null);assert.deepEqual(signs.answers.map(a=>a.status),[401,200]);assert.deepEqual(await signs.settled(),{written:2,created:2,refused:0,effects:1},'a resend is seen, here after a 401 before the call');
 const proto=PerRequestHTTPServerTransport.prototype,{handleMessage,send}=proto;t.after(()=>{proto.handleMessage=handleMessage;proto.send=send;});
 const isCall=message=>message.method==='tools/call';
 for(const [status,text,fault] of [
  [500,/^\{"jsonrpc":"2\.0",.*"code":-32603/,()=>{proto.handleMessage=async function(message,extra){const answer=await handleMessage.call(this,message,extra);if(isCall(message))throw new Error(INNER);return answer;};}],
  [499,/^$/,p=>{proto.send=async function(message,options){return p.count()?this.close():send.call(this,message,options);};}]]){
  const p=await place(t,false,{mode:'per-call'}),sdk=await sdkClient(t,p);fault(p);
  const error=await sdk.call();proto.handleMessage=handleMessage;proto.send=send;
  assert.equal(sdk.answers.length,1,String(status));assert.equal(sdk.answers[0].status,status);assert.match(sdk.answers[0].text,text);assert.equal(sdk.answers[0].text.includes(INNER),false);
  assert.ok(error instanceof Error,'the client reports an error');t.diagnostic(status+' '+error.name+': '+error.message.slice(0,120));
  assert.deepEqual(await sdk.settled(),{written:1,created:1,refused:0,effects:1},status+': sent once');
 }
});
test('loopback, per-call: closing the gateway during a call cuts the connection without an answer; the MCP client does not send the call again',{timeout:120000},async t=>{
 const p=await place(t,false,{mode:'per-call'}),sdk=await sdkClient(t,p);writeFileSync(join(p.directory,'tickets.control.json'),JSON.stringify({delay:300}),{mode:0o600});
 const pending=sdk.call();await made(p.count);const closed=p.close(),error=await pending;await closed;
 assert.deepEqual(sdk.answers,[],'no answer');assert.ok(error instanceof Error);t.diagnostic(error.name+': '+error.message+' '+(error.cause?.code??''));
 await p.f.restart(); // the same address answers again, so that a late resend would arrive
 assert.deepEqual(await sdk.settled(),{written:1,created:1,refused:0,effects:1},'sent once');
});
