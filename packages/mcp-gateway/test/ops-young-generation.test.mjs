// MEM-01 D15(c) (Coordinator rulings 20261118T051837Z item 2; MEASURE-05 ruling 3; 3A packet condition 8), Builder's coding
// agent, 18 Nov 2026. The ops CLI re-executes snapshot, verify and inspect once, with process.execve, as
//   node <execArgv> --max-semi-space-size=8 <argv>   with UV_THREADPOOL_SIZE=16 and a private marker,
// before the command reads any input. Same pid; exit code and signal pass through; the operator's flag (node options or
// NODE_OPTIONS) and UV_THREADPOOL_SIZE win; the marker stops a second re-exec; public output does not change (no
// ExperimentalWarning); where process.execve is missing the command runs in-process and the memory coverage view says
// "young-generation bound: not applied".
// A probe (test only) records, in every process image, its pid, execArgv, pool size and marker, every open of a file under
// the case directory, and the new-space size at exit.
// 3A fix M9 (blind review 3A-01 finding 9; Coordinator ruling; D40 change): an operator preload or loader now stops the
// re-exec (its hooks must never run twice), so the probe is no longer a preload: it is the entry module itself (wrap.mjs),
// which imports the ops CLI after recording; the re-executed image runs the same entry again. "Missing execve" is made by
// the entry too (not a preload). The coverage readout carries the bound in effect and its reason (3A fix M10).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url)),DIST=new URL('../dist/',import.meta.url).href;
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION',GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH';
// Coordinator ruling on RSS-GAP-02 (D40): the re-exec also adds --heap-growing-percent=30 when a probe of this Node with the
// flag exits 0 (slice-A review High 2; ops-old-generation-growth.test.mjs and ops-growth-probe.test.mjs cover it).
const GROWTH=spawnSync(process.execPath,['--max-semi-space-size=8','--heap-growing-percent=30','-e','0'],{stdio:'ignore'}).status===0?['--heap-growing-percent=30']:[];
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-young-generation-'))));
const work=temp(),PROBE=path.join(work,'probe.mjs'),NO_EXECVE=path.join(work,'no-execve.mjs');
fs.writeFileSync(PROBE,`import fs from 'node:fs';import v8 from 'node:v8';import {syncBuiltinESMExports} from 'node:module';
const out=process.env.YG_PROBE_OUT,watch=process.env.YG_PROBE_WATCH,marker=process.env.${MARKER}??null,write=fs.appendFileSync;
const line=o=>write(out,JSON.stringify({pid:process.pid,marker,...o})+'\\n');
line({phase:'start',execArgv:process.execArgv,uv:process.env.UV_THREADPOOL_SIZE??null,nodeOptions:process.env.NODE_OPTIONS??null,heapSizeLimit:v8.getHeapStatistics().heap_size_limit});
if(watch){for(const name of ['openSync','readFileSync','statSync','lstatSync','existsSync','readdirSync','opendirSync','realpathSync']){const original=fs[name];
  fs[name]=function(p,...rest){if(typeof p==='string'&&p.startsWith(watch))line({phase:'open',call:name,path:p});return original.call(this,p,...rest);};}syncBuiltinESMExports();}
process.on('exit',code=>{const ns=v8.getHeapSpaceStatistics().find(s=>s.space_name==='new_space');line({phase:'exit',code,newSpace:ns?.space_size??null});});
if(process.env.YG_PROBE_BLOCK==='1'&&marker!==null){line({phase:'blocking'});const until=Date.now()+30000;while(Date.now()<until)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,50);}
`);
fs.writeFileSync(NO_EXECVE,"delete process.execve;\n");
const WRAP=path.join(work,'wrap.mjs');
fs.writeFileSync(WRAP,fs.readFileSync(PROBE,'utf8')+`if(process.env.YG_PROBE_NO_EXECVE==='1')delete process.execve;
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('YG_PROBE')));
function run(args,{node=[],env={},probe=true,watch,noExecve=false}={}){
  const out=path.join(temp(),'probe.jsonl');fs.writeFileSync(out,'');
  const r=spawnSync(process.execPath,[...node,probe?WRAP:OPS,...args],{encoding:'utf8',timeout:60000,env:{...clean(),YG_PROBE_OUT:out,...(watch?{YG_PROBE_WATCH:watch}:{}),...(noExecve?{YG_PROBE_NO_EXECVE:'1'}:{}),...env}});
  const lines=fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l));
  return {...r,lines,starts:lines.filter(l=>l.phase==='start'),opens:lines.filter(l=>l.phase==='open'),exits:lines.filter(l=>l.phase==='exit')};
}
// 3A fix M10 (Coordinator ruling; D40): the result now carries "youngGenerationBound", which by design differs between a
// re-executed run ("applied:8") and one that already has the flag ("operator:8"); like maxRss it is masked here.
// Coordinator ruling on RSS-GAP-02 (D40): "oldGenerationGrowth" differs the same way ("applied:30" against a reason); masked.
const mask=s=>s.replace(/"maxRss": \d+/g,'"maxRss": 0').replace(/"youngGenerationBound": "[^"]*"/g,'"youngGenerationBound": "*"').replace(/"oldGenerationGrowth": "[^"]*"/g,'"oldGenerationGrowth": "*"');
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=run(['snapshot','--config',f.configFile,'--directory',snap],{probe:false});assert.equal(s.status,0,s.stderr);
  return fixture={root,caseDir:path.join(root,'case'),configFile:f.configFile,snap};
}

test('D15(c): snapshot, verify and inspect re-execute once with --max-semi-space-size=8 and UV_THREADPOOL_SIZE=16 (same pid), before reading any input; other commands do not',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  for(const [name,args] of [['snapshot',['snapshot','--config',c.configFile,'--directory',path.join(temp(),'s')]],['verify',['verify','--directory',c.snap]],['inspect',['inspect','--config',c.configFile]]]){
    const r=run(args,{watch:c.root});
    assert.equal(r.status,0,name+': '+r.stderr);assert.equal(r.signal,null);
    assert.equal(r.starts.length,2,name+': exactly one re-exec');
    const [parent,child]=r.starts;
    assert.equal(parent.marker,null);assert.equal(parent.uv,null);assert.ok(!parent.execArgv.some(a=>a.startsWith('--max-semi-space-size')));
    assert.equal(child.pid,parent.pid,name+': the image is replaced in place');assert.equal(child.marker,'1:'+child.pid);assert.equal(child.uv,'16');
    assert.deepEqual(child.execArgv,[...parent.execArgv,'--max-semi-space-size=8',...GROWTH],name+': the child carries the flag');
    assert.deepEqual(r.opens.filter(o=>o.marker===null),[],name+': nothing under the case was read or opened before the re-exec');
    assert.ok(r.opens.length>0,name+': the probe sees the command\'s own reads');
    assert.equal(r.exits.length,1,name+': one process image exits');assert.equal(r.exits[0].marker,'1:'+r.exits[0].pid);assert.ok(r.exits[0].newSpace<=16*1024*1024,name+': new space within 2 x 8 MiB: '+r.exits[0].newSpace);
  }
  for(const args of [['--version'],['relay-queue','--config',c.configFile],['help']]){const r=run(args);assert.equal(r.starts.length,1,args[0]+': no re-exec');}
});
test('D15(c): no second re-exec; a marker set by the environment without the flag leaves the bound off (reported as not applied, below)',async()=>{
  const c=await caseOnce(),r=run(['verify','--directory',c.snap],{env:{[MARKER]:'x'}});
  assert.equal(r.status,0,r.stderr);assert.equal(r.starts.length,1);assert.ok(!r.starts[0].execArgv.some(a=>a.startsWith('--max-semi-space-size')));assert.equal(r.starts[0].uv,null);
});
test('D15(c): the operator\'s --max-semi-space-size (node option or NODE_OPTIONS) and UV_THREADPOOL_SIZE win',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  let r=run(args,{node:['--max-semi-space-size=4']});assert.equal(r.status,0,r.stderr);assert.equal(r.starts.length,2,'re-exec for the pool only');
  assert.deepEqual(r.starts[1].execArgv.filter(a=>a.startsWith('--max-semi-space-size')),['--max-semi-space-size=4']);assert.equal(r.starts[1].uv,'16');
  r=run(args,{node:['--max-semi-space-size=4'],env:{UV_THREADPOOL_SIZE:'3'}});assert.equal(r.status,0,r.stderr);assert.equal(r.starts.length,1,'both given: no re-exec');assert.equal(r.starts[0].uv,'3');
  r=run(args,{env:{UV_THREADPOOL_SIZE:'5'}});assert.equal(r.status,0,r.stderr);assert.equal(r.starts.length,2);assert.equal(r.starts[1].uv,'5');assert.ok(r.starts[1].execArgv.includes('--max-semi-space-size=8'));
  r=run(args,{env:{NODE_OPTIONS:'--max-semi-space-size=4'}});assert.equal(r.status,0,r.stderr);assert.equal(r.starts.length,2);
  assert.ok(!r.starts[1].execArgv.some(a=>a.startsWith('--max-semi-space-size')),'NODE_OPTIONS keeps the operator value');assert.equal(r.starts[1].nodeOptions,'--max-semi-space-size=4');assert.equal(r.starts[1].uv,'16');
  // A quoted NODE_OPTIONS token (Astra 20261118T111439Z): Node applies it like the unquoted one; no explicit =8 replaces it.
  const quoted='"--max-semi-space-size=16"',q=run(args,{env:{NODE_OPTIONS:quoted}}),u=run(args,{env:{NODE_OPTIONS:'--max-semi-space-size=16'}}),d=run(args);
  for(const x of [q,u,d]){assert.equal(x.status,0,x.stderr);assert.equal(x.starts.length,2);}
  assert.ok(!q.starts[1].execArgv.some(a=>a.startsWith('--max-semi-space-size')),'quoted: no --max-semi-space-size=8 is added');assert.equal(q.starts[1].nodeOptions,quoted);assert.equal(q.starts[1].uv,'16','re-exec for the pool only');
  assert.equal(q.starts[1].heapSizeLimit,u.starts[1].heapSizeLimit,'quoted: the child keeps the V8 limit of the unquoted 16 MiB control');
  assert.notEqual(q.starts[1].heapSizeLimit,d.starts[1].heapSizeLimit,'quoted: not the limit of the default 8 MiB bound');
  // The memory coverage view reads the same tokens: the quoted forms Node accepts say "applied".
  const bound=nodeOptions=>{const x=spawnSync(process.execPath,['--input-type=module','-e',`import {youngGenerationBound} from ${JSON.stringify(DIST+'young-generation.js')};process.stdout.write(youngGenerationBound());`],{encoding:'utf8',timeout:60000,env:{...clean(),NODE_OPTIONS:nodeOptions}});assert.equal(x.status,0,x.stderr);return x.stdout;};
  // VERIFY-3A-03 finding 8, --import variant (Coordinator ruling): a direct call has no restart to verify NODE_OPTIONS, so the
  // value is read as the operator's only where NODE_OPTIONS is read at exec (Linux); elsewhere the unverifiable reason.
  const expected=process.platform==='linux'?'operator:16':'not applied:original NODE_OPTIONS unverifiable; set --max-semi-space-size=8 on the node command line';
  for(const o of [quoted,'--max-semi-space-size="16"','"--max\\-semi-space-size=16"','"--max-semi-space-size=16" --expose-gc','--max-semi-space-size=16'])assert.equal(bound(o),expected,o);
  for(const o of ['--expose-gc','"--expose-gc"'])assert.equal(bound(o),'not applied:not started by the ops CLI',o);
});
test('D15(c): public output unchanged: stdout and stderr equal a run that already has the flag (maxRss masked); refusals byte-identical; no ExperimentalWarning',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),given={node:['--max-semi-space-size=8'],env:{UV_THREADPOOL_SIZE:'16'}};
  for(const args of [['verify','--directory',c.snap],['inspect','--config',c.configFile]]){
    const a=run(args),b=run(args,given),w=run(args,{node:['--trace-warnings']});
    assert.equal(a.starts.length,2);assert.equal(b.starts.length,1);assert.equal(w.starts.length,2);
    assert.equal(a.status,0);assert.equal(b.status,0);assert.equal(w.status,0);
    assert.equal(a.stderr,'',args[0]+': nothing on stderr');assert.equal(b.stderr,'');assert.equal(w.stderr,'','no warning, even with --trace-warnings');
    assert.ok(a.stdout.length>100&&/"maxRss": \d+/.test(a.stdout));
    assert.equal(mask(a.stdout),mask(b.stdout),args[0]+': stdout');assert.equal(mask(w.stdout),mask(b.stdout));
  }
  const missing=path.join(temp(),'absent'),a=run(['verify','--directory',missing]),b=run(['verify','--directory',missing],given);
  assert.equal(a.starts.length,2);assert.equal(a.status,2);assert.equal(b.status,2);assert.equal(a.stdout,b.stdout);assert.equal(a.stderr,b.stderr,'refusal byte-identical');
  assert.match(a.stderr,/^\{"status":"REFUSED"/);assert.doesNotMatch(a.stderr,/ExperimentalWarning|execve/);
});
test('D15(c): fallback where process.execve is missing: in-process, same output, and the memory coverage view says "young-generation bound: not applied"',async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  const f=run(args,{noExecve:true}),b=run(args,{node:['--max-semi-space-size=8'],env:{UV_THREADPOOL_SIZE:'16'}});
  assert.equal(f.status,0,f.stderr);assert.equal(f.starts.length,1,'no re-exec');assert.equal(f.stderr,'');assert.equal(mask(f.stdout),mask(b.stdout));
  // The coverage view itself, in a process whose re-exec returned without the bound (the pool size is given, so a process
  // that has the flag does not re-execute).
  const probe=path.join(work,'coverage-view.mjs');
  fs.writeFileSync(probe,`import {verifySnapshot} from ${JSON.stringify(DIST+'operations.js')};import * as coverage from ${JSON.stringify(DIST+'command-memory-coverage.js')};
import {reexecWithYoungGenerationBound} from ${JSON.stringify(DIST+'young-generation.js')};
if(process.env.YG_NO_EXECVE==='1')delete process.execve; // missing execve, made without a preload
reexecWithYoungGenerationBound([process.argv[0],'ops-cli','verify']);
const result=verifySnapshot(process.argv[2]);
let view;try{view=coverage.captureCommandMemoryCoverage('verify',result);}catch(e){view={error:String(e.code??e.message)};}
process.stdout.write(JSON.stringify({status:result.status,youngGenerationBound:view.youngGenerationBound??view.error})+'\\n');
`);
  const view=(node,env={})=>{const r=spawnSync(process.execPath,[...node,probe,c.snap],{encoding:'utf8',timeout:60000,env:{...clean(),UV_THREADPOOL_SIZE:'16',...env}});assert.equal(r.status,0,r.stderr);assert.equal(r.stderr,'');return JSON.parse(r.stdout);};
  const missingExecve=view([],{YG_NO_EXECVE:'1'});
  assert.equal(missingExecve.status,'PRIVATE_SNAPSHOT_VERIFIED');assert.equal(missingExecve.youngGenerationBound,'not applied:re-exec unavailable; set --max-semi-space-size=8');
  assert.equal(view(['--max-semi-space-size=8']).youngGenerationBound,'operator:8');
  assert.equal(view(['--max-semi-space-size=8'],{YG_NO_EXECVE:'1'}).youngGenerationBound,'operator:8');
});
test('D15(c): the exit code and a signal propagate through the re-exec (same pid)',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  const refused=run(['verify','--directory',path.join(temp(),'absent')]);assert.equal(refused.starts.length,2);assert.equal(refused.status,2);
  const usage=run(['verify']);assert.equal(usage.starts.length,2);assert.equal(usage.status,2);assert.match(usage.stderr,/"reason":"USAGE"/);
  const out=path.join(temp(),'probe.jsonl');fs.writeFileSync(out,'');
  const child=spawn(process.execPath,[WRAP,'verify','--directory',c.snap],{env:{...clean(),YG_PROBE_OUT:out,YG_PROBE_BLOCK:'1'},stdio:['ignore','pipe','pipe']});
  const closed=new Promise(resolve=>child.on('close',(code,signal)=>resolve({code,signal})));
  const lines=()=>fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l));
  for(const until=Date.now()+30000;!lines().some(l=>l.phase==='blocking');){if(Date.now()>until)throw new Error('the re-executed image never started');await new Promise(r=>setTimeout(r,25));}
  child.kill('SIGTERM');const end=await closed;
  assert.deepEqual(end,{code:null,signal:'SIGTERM'});
  const starts=lines().filter(l=>l.phase==='start');assert.equal(starts.length,2);assert.ok(starts.every(s=>s.pid===child.pid),'the signalled pid is the re-executed image');
});
test('D15(c): the ExperimentalWarning of process.execve is dropped (Node 24 schedules it after the image is replaced; the guard also covers an emitter that warns at the call)',async()=>{
  const {reexecWithYoungGenerationBound}=await import(DIST+'young-generation.js');
  const saved={execve:Object.getOwnPropertyDescriptor(process,'execve'),uv:process.env.UV_THREADPOOL_SIZE,marker:process.env[MARKER],nodeOptions:process.env.NODE_OPTIONS};
  const warnings=[],calls=[],onWarning=w=>warnings.push(w);process.on('warning',onWarning);
  delete process.env.UV_THREADPOOL_SIZE;delete process.env[MARKER];delete process.env.NODE_OPTIONS;
  Object.defineProperty(process,'execve',{configurable:true,writable:true,value:(file,args,env)=>{
    process.emitWarning('process.execve is an experimental feature and might change at any time','ExperimentalWarning');
    calls.push({file,args,env});throw new Error('test: image not replaced');}});
  try{
    reexecWithYoungGenerationBound([process.execPath,OPS,'verify','--directory','x']);
    await new Promise(resolve=>setImmediate(resolve));await new Promise(resolve=>setTimeout(resolve,20));
  }finally{
    process.off('warning',onWarning);if(saved.execve)Object.defineProperty(process,'execve',saved.execve);else delete process.execve;
    for(const [k,v] of [['UV_THREADPOOL_SIZE',saved.uv],[MARKER,saved.marker],['NODE_OPTIONS',saved.nodeOptions]])if(v===undefined)delete process.env[k];else process.env[k]=v;
  }
  assert.equal(calls.length,1);assert.equal(calls[0].file,process.execPath);
  assert.deepEqual(calls[0].args,[process.execPath,...process.execArgv,'--max-semi-space-size=8',...GROWTH,OPS,'verify','--directory','x']);
  assert.equal(calls[0].env[MARKER],'1:'+process.pid);assert.equal(calls[0].env.UV_THREADPOOL_SIZE,'16');
  assert.deepEqual(warnings.filter(w=>w.name==='ExperimentalWarning'),[],'no ExperimentalWarning is emitted');
  const later=[];const other=w=>later.push(w);process.on('warning',other);process.emitWarning('a later warning','ExperimentalWarning');await new Promise(r=>setImmediate(r));process.off('warning',other);
  assert.equal(later.length,1,'process.emitWarning is restored after the call');
});
