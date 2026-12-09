import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createDemoCase } from '../dist/demo.js';
import { createGateway, operationIdentity } from '../dist/gateway.js';
import { dispatchPaths, readBarrierChain } from '../dist/dispatch-files.js';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

test('recorded gateway sees required witness added after gateway opening', {timeout:120000}, async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'h2-witness-policy-')));
  const witness=await startFakeWitness({name:'h2-policy-change'}); let gateway;
  t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
  gateway=await createGateway({...f.config,local:f.local});
  assert.equal((await gateway.run('create_incident_ticket',{title:'before policy'})).status,'FORWARDED');
  await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  const live=await gateway.run('create_incident_ticket',{title:'witness available after policy change'});
  assert.equal(live.status,'FORWARDED',JSON.stringify(live));
  witness.down=true;
  const tickets=()=>readdirSync(f.directory).filter(name=>/^ticket-\d+\.json$/.test(name)).sort();
  const before=tickets();const result=await gateway.run('create_incident_ticket',{title:'witness down after policy change'});
  console.log(JSON.stringify({result:result.status,reason:result.reason ?? result.code ?? null,before:before.length,after:tickets().length}));
  assert.equal(result.status,'REFUSED',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');
  assert.deepEqual(tickets(),before);
  witness.down=false;
  const recovered=await gateway.run('create_incident_ticket',{title:'witness recovered'});
  assert.equal(recovered.status,'FORWARDED',JSON.stringify(recovered));
  assert.equal(tickets().length,before.length+1);
});

test('a signed binding during one gateway call gates the next call', {timeout:120000}, async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-midcall-')));
  const witness=await startFakeWitness({name:'witness-midcall',seed:44}); let gateway,release,entered;
  const waitForEntry=new Promise(resolve=>{entered=resolve;});
  const waitForRelease=new Promise(resolve=>{release=resolve;});let pause=true;
  t.after(async()=>{release();if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
  const local={...f.local,async signHash(hash){if(pause){pause=false;entered();await waitForRelease;}return f.local.signHash(hash);}};
  gateway=await createGateway({...f.config,local});
  const pending=gateway.run('create_incident_ticket',{title:'call before binding'});
  await waitForEntry;
  await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  witness.down=true;release();
  const first=await pending;
  const tickets=()=>readdirSync(f.directory).filter(name=>/^ticket-\d+\.json$/.test(name)).sort();
  const before=tickets();const next=await gateway.run('create_incident_ticket',{title:'next call after binding'});
  assert.equal(next.status,'REFUSED',JSON.stringify(next));assert.equal(next.reason,'WITNESS_UNAVAILABLE');
  assert.deepEqual(tickets(),before,'the subsequent call must not reach upstream');
  console.log(JSON.stringify({first:first.status,next:next.status,reason:next.reason,tickets:before.length}));
});

test('a signed unbinding during a gateway call applies on the next call', {timeout:120000}, async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-midcall-unbind-')));
  const witness=await startFakeWitness({name:'witness-midcall-unbind',seed:45});let gateway,release,entered;
  const waitForEntry=new Promise(resolve=>{entered=resolve;});
  const waitForRelease=new Promise(resolve=>{release=resolve;});let pause=true;
  t.after(async()=>{release();if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
  await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  const local={...f.local,async signHash(hash){if(pause){pause=false;entered();await waitForRelease;}return f.local.signHash(hash);}};
  gateway=await createGateway({...f.config,local});
  const pending=gateway.run('create_incident_ticket',{title:'call before unbinding'});
  await waitForEntry;await f.owner.removeWitness(witness.verifierKey);witness.down=true;release();
  const first=await pending;
  const tickets=()=>readdirSync(f.directory).filter(name=>/^ticket-\d+\.json$/.test(name)).sort();
  const before=tickets();const next=await gateway.run('create_incident_ticket',{title:'next call after unbinding'});
  assert.equal(next.status,'FORWARDED',JSON.stringify(next));assert.equal(tickets().length,before.length+1);
  console.log(JSON.stringify({first:first.status,next:next.status,tickets:tickets().length}));
});

test('rebound witness requires a post-binding answer despite the default cache window',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-rebind-cache-')));const witness=await startFakeWitness({name:'witness-rebind-cache',seed:47});let gateway;
 t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:false});
 gateway=await createGateway({...f.config,local:f.local});
 const first=await gateway.run('create_incident_ticket',{title:'before signed rebind'});assert.equal(first.status,'FORWARDED',JSON.stringify(first));
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true});
 witness.down=true;const before=readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x));
 const next=await gateway.run('create_incident_ticket',{title:'after signed rebind'});
 console.log(JSON.stringify({status:next.status,reason:next.reason??null,before:before.length,after:readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)).length}));
 assert.equal(next.status,'REFUSED',JSON.stringify(next));assert.equal(next.reason,'WITNESS_UNAVAILABLE');assert.deepEqual(readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)),before);
});

test('exactly-once witness preflight refusal preserves witness reason',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-exact-reason-')));const witness=await startFakeWitness({name:'witness-exact-reason',seed:48});let gateway;
 t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'exactly-once'});gateway=await createGateway({...f.config,local:f.local});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});witness.down=true;
 const before=readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x));const result=await gateway.run('create_incident_ticket',{});
 console.log(JSON.stringify({status:result.status,reason:result.reason??null,before:before.length,after:readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)).length}));
 assert.equal(result.status,'REFUSED',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');assert.equal(result.mayHaveCommitted,true);assert.deepEqual(readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)),before);
});

test('exactly-once preflight preserves uncertainty for an already admitted job',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-exact-prior-')));const witness=await startFakeWitness({name:'witness-exact-prior',seed:49});let gateway;
 t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'exactly-once'});gateway=await createGateway({...f.config,local:f.local});
 const args={title:'existing operation'};const first=await gateway.run('create_incident_ticket',args);
 assert.equal(first.status,'RESPONSE_RETAINED',JSON.stringify(first));
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true});witness.down=true;
 const before=readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x));const next=await gateway.run('create_incident_ticket',args);
 assert.equal(next.status,'REFUSED',JSON.stringify(next));assert.equal(next.reason,'WITNESS_UNAVAILABLE');assert.equal(next.externalOutcome,'NOT_PROVEN');assert.equal(next.mayHaveCommitted,true);assert.deepEqual(readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)),before);
});

test('exactly-once witness refusal preserves uncertainty when the history lock is busy',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-exact-busy-')));const witness=await startFakeWitness({name:'witness-exact-busy',seed:54});let gateway,holder;
 t.after(async()=>{holder?.close();if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'exactly-once'});gateway=await createGateway({...f.config,local:f.local});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});witness.down=true;
 holder=openHistoryStore(f.local.historyFile,{witness:false});
 const result=await holder.withExclusiveWriter(()=>gateway.run('create_incident_ticket',{title:'while locked'}));
 assert.equal(result.status,'REFUSED',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');assert.equal(result.mayHaveCommitted,true);assert.equal(result.externalOutcome,'NOT_PROVEN');
});

test('exactly-once witness refusal does not disregard an orphaned report',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-exact-report-')));const witness=await startFakeWitness({name:'witness-exact-report',seed:55});let gateway;
 t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'exactly-once'});gateway=await createGateway({...f.config,local:f.local});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});witness.down=true;
 const job=f.config.operations.find(x=>x.name==='create_incident_ticket');const operationId=operationIdentity(f.local.domain,job.businessKey);
 writeFileSync(dispatchPaths(f.config.storage,operationId).report,'{}',{mode:0o600});
 const result=await gateway.run(job.name,{title:'orphaned report'});
 assert.equal(result.status,'REFUSED',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');assert.equal(result.mayHaveCommitted,true);
});

test('witness refusal stays uncertain with an orphan numbered barrier',{ skip: WIN_SKIP_SYMLINK,timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-exact-barrier-')));const witness=await startFakeWitness({name:'witness-exact-barrier',seed:56});let gateway;
 t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'exactly-once'});gateway=await createGateway({...f.config,local:f.local});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});witness.down=true;
 const job=f.config.operations.find(x=>x.name==='create_incident_ticket');const operationId=operationIdentity(f.local.domain,job.businessKey);
 const base=dispatchPaths(f.config.storage,operationId).barrier;
 // B2-PACKING-04 §7.1: a chain started after B2 lives in barriers/<stem>/, and each call lists that whole folder.
 mkdirSync(dirname(base),{recursive:true,mode:0o700});const numbered=base.replace(/barrier-0\.json$/,'barrier-1.json');writeFileSync(numbered,'{}',{mode:0o600});
 assert.throws(()=>readBarrierChain(f.config.storage,{operationId}),e=>e.code==='ADMISSION_MISMATCH');
 rmSync(numbered);const malformed=base.replace(/barrier-0\.json$/,'barrier-odd');writeFileSync(malformed,'x',{mode:0o600});
 assert.throws(()=>readBarrierChain(f.config.storage,{operationId}),e=>e.code==='ADMISSION_MISMATCH');rmSync(malformed);
 symlinkSync('missing-barrier-target',numbered);assert.throws(()=>readBarrierChain(f.config.storage,{operationId}),e=>e.code==='ADMISSION_MISMATCH');
 const result=await gateway.run(job.name,{title:'orphan barrier'});
 assert.equal(result.status,'REFUSED',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');assert.equal(result.mayHaveCommitted,true);
});

test('a restored pre-job local view cannot prove an earlier external effect absent',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-exact-restore-')));const witness=await startFakeWitness({name:'witness-exact-restore',seed:57});let stale,runner;
 t.after(async()=>{if(stale)await stale.close();if(runner)await runner.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'exactly-once'});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
 stale=await createGateway({...f.config,local:f.local});
 const prefix='history.jsonl', files=new Map(readdirSync(f.directory).filter(n=>n.startsWith(prefix)&&lstatSync(join(f.directory,n)).isFile()).map(n=>[n,readFileSync(join(f.directory,n))]));
 const saved=join(root,'saved-records');cpSync(f.config.storage,saved,{recursive:true});
 runner=await createGateway({...f.config,local:f.local});const job=f.config.operations.find(x=>x.name==='create_incident_ticket'),args={title:'before restoring local history'};
 const prior=await runner.run(job.name,args);assert.equal(prior.status,'RESPONSE_RETAINED',JSON.stringify(prior));
 const paths=dispatchPaths(f.config.storage,operationIdentity(f.local.domain,job.businessKey));assert.equal(existsSync(paths.attempt),true,'a durable attempt existed');
 assert.equal(readdirSync(f.directory).filter(n=>/^ticket-\d+\.json$/.test(n)).length,1,'the upstream effect occurred');await runner.close();runner=undefined;
 for(const n of readdirSync(f.directory).filter(n=>n.startsWith(prefix)&&lstatSync(join(f.directory,n)).isFile()))rmSync(join(f.directory,n));
 for(const [n,bytes] of files)writeFileSync(join(f.directory,n),bytes,{mode:0o600});
 for(const n of readdirSync(f.config.storage))rmSync(join(f.config.storage,n),{recursive:true,force:true});cpSync(saved,f.config.storage,{recursive:true});
 witness.down=true;const result=await stale.run(job.name,args);
 assert.equal(result.status,'REFUSED',JSON.stringify(result));assert.equal(result.reason,'WITNESS_UNAVAILABLE');assert.equal(result.mayHaveCommitted,true);assert.equal(result.externalOutcome,'NOT_PROVEN');
 assert.equal(readdirSync(f.directory).filter(n=>/^ticket-\d+\.json$/.test(n)).length,1);
});

test('a changed binding requires a fresh answer even when requireOnOpen is false',{timeout:120000},async t=>{
 const root=tracked(mkdtempSync(join(tmpdir(),'witness-nonrequired-rebind-')));const witness=await startFakeWitness({name:'witness-nonrequired-rebind',seed:50});let gateway;
 t.after(async()=>{if(gateway)await gateway.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 const f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
 await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:false});gateway=await createGateway({...f.config,local:f.local});
 assert.equal((await gateway.run('create_incident_ticket',{title:'before'})).status,'FORWARDED');
 const rebind=await f.owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'async',requireOnOpen:false,maxUnwitnessedEvents:100});assert.ok(rebind.eventId,'a new signed binding must be recorded');witness.down=true;
 const before=readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x));const next=await gateway.run('create_incident_ticket',{title:'after'});
 assert.equal(next.status,'REFUSED',JSON.stringify(next));assert.equal(next.reason,'WITNESS_UNAVAILABLE');assert.deepEqual(readdirSync(f.directory).filter(x=>/^ticket-\d+\.json$/.test(x)),before);
});
