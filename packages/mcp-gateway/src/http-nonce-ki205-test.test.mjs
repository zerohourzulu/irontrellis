import {test} from 'node:test';
import {tracked} from '../test/support/tmp.mjs';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,readFileSync,readdirSync,existsSync,unlinkSync} from 'node:fs';
import {realpathSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {fork} from 'node:child_process';
import {createAssertionVerifier,createRequestAssertion} from '../dist/http-private.mjs';
import {recoverDeadHost,LOCK_FILE} from '../dist/operations.js';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);
const baseline=process.env.CL205_EXPECT_BASELINE==='1',start=1700000000000;
function setup(t){
 const directory=tracked(realpathSync(mkdtempSync(join(process.env.CL205_NONCE_TEST_PARENT??tmpdir(),'cl205-nonce-')))),pair=generateKeyPairSync('ed25519'),peer=Buffer.from('synthetic peer'),resource='https://gateway.test/mcp';
 let now=start;const socket={encrypted:true,authorized:true,exportKeyingMaterial:()=>Buffer.alloc(32,1),getPeerCertificate:()=>({raw:peer}),servername:'localhost'};
 const options={peerFingerprint:createHash('sha256').update(peer).digest('hex'),assertionPublicKey:pair.publicKey,nonceDirectory:directory,resource,now:()=>now,servername:'localhost'};
 const access={identity:{issuer:'https://issuer.test/',subject:'alice',clientId:'client',bindingId:'agent-a',tokenId:'token'},binding:{tenant:'tenant-a',revision:'mapping-1'},expiresAt:Math.floor(start/1000)+86400,assertCurrent:()=>{}};
 const bytes=Buffer.from('{}'),headers={'content-type':'application/json'};
 const make=()=>createRequestAssertion({resource,method:'POST',path:'/mcp',headers,bytes,access,socket,now:()=>now},pair.privateKey);
 const req=header=>({socket,method:'POST',url:'/mcp',headers:{...headers,'irontrellis-request-assertion':header}});
 const open=()=>createAssertionVerifier(options),verify=(v,h)=>v.verify(req(h),bytes,access);
 return {directory,pair,options,open,make,verify,get now(){return now},set now(n){now=n}};
}
const code=(e,c)=>e?.code===c;
test('more than 4096 assertions: old implementation exhausts; candidate rolls safely', {timeout:180000}, t=>{
 const f=setup(t),v=f.open();t.after(()=>v.close?.());let first,last;
 for(let i=0;i<4100;i++){
  f.now=start+i*2;const h=f.make();if(i===0)first=h;last=h;
  try{f.verify(v,h)}catch(e){if(baseline){assert.equal(i,4096);assert.ok(code(e,'PRIVATE_NONCE_CAPACITY'));console.log('old implementation failed closed at assertion 4097');return;}throw e;}
 }
 assert.equal(baseline,false,'baseline unexpectedly completed');assert.ok(existsSync(join(f.directory,'nonce-clock-floor.json')));
 assert.throws(()=>f.verify(v,last),e=>code(e,'EEXIST'));v.close();
 // A restart and wall-clock rollback to the earlier assertion cannot resurrect pruned nonces.
 f.now=start;const restarted=f.open();t.after(()=>restarted.close());assert.throws(()=>f.verify(restarted,first),e=>code(e,'ACCESS_NOT_CURRENT'));
 f.now=start+8200;assert.throws(()=>f.verify(restarted,first),e=>code(e,'PRIVATE_ASSERTION_INVALID'));
 const fresh=f.make();f.verify(restarted,fresh);console.log('candidate accepted 4100 unique assertions and refused restart rollback');
});
test('live boundary nonce survives collection and expired entries are removed', {skip:baseline}, t=>{
 const f=setup(t),v=f.open();t.after(()=>v.close());f.now=start-5000;const live=f.make();f.verify(v,live);const nonce=JSON.parse(Buffer.from(live.split('.')[0],'base64url')).nonce;
 const row=JSON.stringify({version:'irontrellis-private-request/1',at:start-10000,expiresAt:Math.floor(start/1000)+86400});
 for(let i=0;i<4095;i++){const id=Buffer.from(String(i).padStart(32,'0')).toString('base64url');writeFileSync(join(f.directory,id+'.json'),row,{mode:0o600});}
 f.now=start;f.verify(v,f.make());assert.ok(existsSync(join(f.directory,nonce+'.json')));assert.throws(()=>f.verify(v,live),e=>code(e,'EEXIST'));
 const names=readdirSync(f.directory).filter(x=>/^[A-Za-z0-9_-]{43}\.json$/.test(x));assert.equal(names.length,2);
});
test('unknown or malformed entries at capacity fail closed before floor or deletions', {skip:baseline}, t=>{
 const f=setup(t),v=f.open();t.after(()=>v.close());const row=JSON.stringify({version:'irontrellis-private-request/1',at:start-10000,expiresAt:Math.floor(start/1000)+86400});
 for(let i=0;i<4095;i++){const id=Buffer.from(String(i).padStart(32,'0')).toString('base64url');writeFileSync(join(f.directory,id+'.json'),row,{mode:0o600});}
 writeFileSync(join(f.directory,'unexpected-evidence'),'',{mode:0o600});assert.throws(()=>f.verify(v,f.make()),e=>code(e,'PRIVATE_NONCE_STATE'));assert.ok(!existsSync(join(f.directory,'nonce-clock-floor.json')));assert.equal(readdirSync(f.directory).length,4097);
 unlinkSync(join(f.directory,'unexpected-evidence'));const bad=Buffer.alloc(32,255).toString('base64url')+'.json';writeFileSync(join(f.directory,bad),'{not-json',{mode:0o600});
 assert.throws(()=>f.verify(v,f.make()),e=>code(e,'INVALID_JSON'));assert.ok(!existsSync(join(f.directory,'nonce-clock-floor.json')));assert.equal(readdirSync(f.directory).length,4097);assert.ok(existsSync(join(f.directory,bad)));
});
test('a full live nonce window refuses without pruning or creating a clock floor', {skip:baseline}, t=>{
 const f=setup(t),v=f.open();t.after(()=>v.close());const row=JSON.stringify({version:'irontrellis-private-request/1',at:start,expiresAt:Math.floor(start/1000)+86400});
 for(let i=0;i<4096;i++){const id=Buffer.from(String(i).padStart(32,'0')).toString('base64url');writeFileSync(join(f.directory,id+'.json'),row,{mode:0o600});}
 assert.throws(()=>f.verify(v,f.make()),e=>code(e,'PRIVATE_NONCE_CAPACITY'));assert.ok(!existsSync(join(f.directory,'nonce-clock-floor.json')));assert.equal(readdirSync(f.directory).filter(x=>/^[A-Za-z0-9_-]{43}\.json$/.test(x)).length,4096);
});
// MR-217(1)(a) and MR-219 (Coordinator rulings on U2, f21 round 4): the live half is unchanged: a second process cannot open a
// nonce directory whose lease a running process holds. The crash half flips: the crashed process's lease stays (fail-closed
// until a start can prove its holder ended), and the next open takes over a lease whose holder on this host has provably
// ended; at 2c9f14e7 the open was refused until recover-dead-host ran (recover-dead-host stays covered by the next test).
test('distinct processes cannot share a nonce directory; crash leaves a lease the next open takes over once its holder provably ended', {skip:baseline,timeout:30000},async t=>{
 const f=setup(t),options={...f.options,assertionPublicKey:f.pair.publicKey.export({type:'spki',format:'pem'})};delete options.now;
 const p=fork(new URL('./http-nonce-lock-child.mjs',import.meta.url),[],{env:{...process.env,CL205_TEST_OPTIONS:JSON.stringify(options)},stdio:['ignore','pipe','pipe','ipc']});
 t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill('SIGKILL')});
 await new Promise((resolve,reject)=>{p.once('message',resolve);p.once('error',reject);setTimeout(()=>reject(new Error('child did not acquire lease')),10000).unref()});
 assert.throws(()=>f.open(),e=>code(e,'HOST_ALREADY_OWNED'));const exited=new Promise(resolve=>p.once('exit',resolve));p.kill('SIGKILL');await exited;
 const lease=join(f.directory,LOCK_FILE);assert.ok(existsSync(lease),'the crashed process left its lease');assert.equal(JSON.parse(readFileSync(lease,'utf8')).pid,p.pid,'the lease is the crashed process\'s');
 const v=f.open();t.after(()=>v.close());assert.equal(JSON.parse(readFileSync(lease,'utf8')).pid,process.pid,'the next open took the ended holder\'s lease over');f.verify(v,f.make());
});
test('kill after durable floor but before deletion: recovery refuses rollback and continues safely', {skip:baseline,timeout:30000},async t=>{
 const f=setup(t),row=JSON.stringify({version:'irontrellis-private-request/1',at:start-10000,expiresAt:Math.floor(start/1000)+86400});
 for(let i=0;i<4096;i++){const id=Buffer.from(String(i).padStart(32,'0')).toString('base64url');writeFileSync(join(f.directory,id+'.json'),row,{mode:0o600});}
 const options={directory:f.directory,at:start,publicKey:f.pair.publicKey.export({type:'spki',format:'pem'}),privateKey:f.pair.privateKey.export({type:'pkcs8',format:'pem'})};
 const p=fork(new URL('./http-nonce-gc-crash-child.mjs',import.meta.url),[],{env:{...process.env,CL205_TEST_OPTIONS:JSON.stringify(options)},stdio:['ignore','pipe','pipe','ipc']});
 t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill('SIGKILL')});
 const result=await new Promise((resolve,reject)=>{p.once('exit',(code,signal)=>resolve({code,signal}));p.once('error',reject);setTimeout(()=>reject(new Error('injected crash did not occur')),15000).unref()});
 killedBySignal(result);assert.equal(JSON.parse(readFileSync(join(f.directory,'nonce-clock-floor.json'),'utf8')).floor,start);
 assert.equal(readdirSync(f.directory).filter(x=>/^[A-Za-z0-9_-]{43}\.json$/.test(x)).length,4096);
 assert.equal(recoverDeadHost(f.directory).status,'DEAD_HOST_LEASE_REMOVED');
 f.now=start-9000;const v=f.open();t.after(()=>v.close());assert.throws(()=>f.verify(v,f.make()),e=>code(e,'ACCESS_NOT_CURRENT'));
 f.now=start;f.verify(v,f.make());assert.equal(readdirSync(f.directory).filter(x=>/^[A-Za-z0-9_-]{43}\.json$/.test(x)).length,1);
});
test('an unfinished clock-floor file does not count and stays; any other unknown name is refused as before', {skip:baseline}, t=>{
 const row=JSON.stringify({version:'irontrellis-private-request/1',at:start-10000,expiresAt:Math.floor(start/1000)+86400}),left='.nonce-floor-'+'a'.repeat(32)+'.tmp';
 const lines=[],write=process.stderr.write;process.stderr.write=function(chunk,...rest){if(String(chunk).includes('.nonce-floor-')){lines.push(String(chunk));return true;}return write.call(this,chunk,...rest);};t.after(()=>{process.stderr.write=write;});
 for(const name of [left,'.nonce-floor-'+'a'.repeat(31)+'.tmp','.nonce-floor-'+'A'.repeat(32)+'.tmp',left+'.json','x'+left]){
  const f=setup(t),v=f.open();t.after(()=>v.close());lines.length=0;
  for(let i=0;i<4096;i++)writeFileSync(join(f.directory,Buffer.from(String(i).padStart(32,'0')).toString('base64url')+'.json'),row,{mode:0o600});
  writeFileSync(join(f.directory,name),'{}',{mode:0o600});
  if(name!==left){assert.throws(()=>f.verify(v,f.make()),e=>code(e,'PRIVATE_NONCE_STATE'));assert.equal(lines.length,0);continue;}
  f.verify(v,f.make());f.now=start+1;f.verify(v,f.make());assert.equal(lines.length,1);assert.ok(existsSync(join(f.directory,left)));
  assert.equal(readdirSync(f.directory).filter(x=>/^[A-Za-z0-9_-]{43}\.json$/.test(x)).length,2,'expired nonces went as before');
 }
});
