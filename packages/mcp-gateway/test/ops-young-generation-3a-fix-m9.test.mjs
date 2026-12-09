// MEM-01 Stage 3A, fixes M9 and M10 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). D15(c)(a,b,c,d);
// 3A packet condition 8. M9 (Coordinator ruling): if execArgv or NODE_OPTIONS holds any preload or loader (-r/--require,
// --import, --loader/--experimental-loader, and their = forms), the ops CLI does not re-execute: the operator's hooks have
// already run once and must never run twice; the command runs in-process and the bound is reported as not applied, with
// the flags the operator can set. M10: the readout shows the bound actually in effect: a positive --max-semi-space-size
// with its value; an explicit zero is the operator's choice and keeps V8's default (not "applied"); without the flag the
// reason (preload, re-exec unavailable, marker without the flag); and the libuv pool in effect.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url)),DIST=new URL('../dist/',import.meta.url).href;
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-yg-m9-'))));
const work=temp();
// An ordinary operator preload: one stderr line per run; optionally it reads all of stdin and records how much it got.
const body=`const fs=require('node:fs');process.stderr.write('PRELOAD-RAN\\n');if(process.env.YG_PRELOAD_STDIN){let n=0;try{n=fs.readFileSync(0).length;}catch{}fs.appendFileSync(process.env.YG_PRELOAD_STDIN,JSON.stringify({pid:process.pid,bytes:n})+'\\n');}`;
const CJS=path.join(work,'preload.cjs'),MJS=path.join(work,'preload.mjs');
fs.writeFileSync(CJS,body+'\n');fs.writeFileSync(MJS,"import {createRequire} from 'node:module';const require=createRequire(import.meta.url);"+body+'\n');
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('YG_')));
const run=(args,{node=[],env={},input}={})=>spawnSync(process.execPath,[...node,OPS,...args],{encoding:'utf8',timeout:60000,env:{...clean(),...env},...(input===undefined?{}:{input})});
// 3A fix M10 (D40): "youngGenerationBound" differs by design between the preloaded run and the flag-given control; masked.
// Coordinator ruling on RSS-GAP-02 (D40): so does "oldGenerationGrowth" (the preload reason against the operator-route reason).
const mask=s=>s.replace(/"maxRss": \d+/g,'"maxRss": 0').replace(/"youngGenerationBound": "[^"]*"/g,'"youngGenerationBound": "*"').replace(/"oldGenerationGrowth": "[^"]*"/g,'"oldGenerationGrowth": "*"');
const PRELOADS=[['--require',{node:['--require',CJS]}],['--import=',{node:['--import='+pathToFileURL(MJS).href]}],['NODE_OPTIONS -r',{env:{NODE_OPTIONS:'-r '+CJS}}]];
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=run(['snapshot','--config',f.configFile,'--directory',snap]);assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap};
}
const given={node:['--max-semi-space-size=8'],env:{UV_THREADPOOL_SIZE:'16'}};
for(const [form,preload] of PRELOADS)
test(`M9 ${form} preload: snapshot (success and refusal), verify and inspect run it once (one line), no re-exec; stdout and the rest of stderr as an unpreloaded run`,async()=>{
  const c=await caseOnce();
  const commands=[['snapshot',d=>['snapshot','--config',c.configFile,'--directory',d]],['snapshot refusal',()=>['snapshot','--config',c.configFile,'--directory',c.snap]],['verify',()=>['verify','--directory',c.snap]],['inspect',()=>['inspect','--config',c.configFile]]];
  for(const [name,args] of commands){
    const p=run(args(path.join(temp(),'s')),{node:preload.node,env:preload.env}),b=run(args(path.join(temp(),'s')),{node:given.node,env:given.env});
    assert.equal(p.status,b.status,name+': same status');assert.equal(p.signal,null);
    assert.deepEqual(p.stderr.split('\n').filter(l=>l==='PRELOAD-RAN'),['PRELOAD-RAN'],name+': the operator preload ran exactly once');
    assert.equal(p.stderr.replace('PRELOAD-RAN\n',''),b.stderr,name+': stderr otherwise unchanged');
    assert.equal(mask(p.stdout),mask(b.stdout),name+': stdout unchanged');
  }
});
test('M9 stdin ownership: a preload that reads stdin gets it once; the command runs in the same image (no second, empty read)',async()=>{
  const c=await caseOnce(),record=path.join(temp(),'stdin.jsonl');
  const r=run(['verify','--directory',c.snap],{node:['--require',CJS],env:{YG_PRELOAD_STDIN:record},input:'abc'});
  assert.equal(r.status,0,r.stderr);
  const rows=fs.readFileSync(record,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l));
  assert.deepEqual(rows.map(x=>x.bytes),[3],'one read of the operator\'s stdin');
});
/** A child that runs the re-exec step for verify with a recording execve, then prints the readout and the execve calls. */
function step({node=[],env={},execve=true}={}){
  const script=`import {reexecWithYoungGenerationBound,youngGenerationBound} from ${JSON.stringify(DIST+'young-generation.js')};import v8 from 'node:v8';
const calls=[];${execve?"process.execve=(file,args,env)=>{calls.push(args);throw new Error('test: not replaced');};":'delete process.execve;'}
reexecWithYoungGenerationBound([process.execPath,'ops-cli','verify']);
process.stdout.write(JSON.stringify({calls:calls.length,bound:youngGenerationBound(),heap:v8.getHeapStatistics().heap_size_limit})+'\\n');`;
  const r=spawnSync(process.execPath,[...node,'--input-type=module','-e',script],{encoding:'utf8',timeout:60000,env:{...clean(),...env}});
  assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout.trim().split('\n').pop());
}
// 3A fix M10 (D40): the readout now uses the three fixed forms of the result key.
test('M9 every preload and loader form, in execArgv or NODE_OPTIONS, stops the re-exec and is reported',()=>{
  const forms=[['-r',CJS],['--require',CJS],['--require='+CJS],['--import',pathToFileURL(MJS).href],['--import='+pathToFileURL(MJS).href],['--loader',pathToFileURL(MJS).href],['--loader='+pathToFileURL(MJS).href],['--experimental-loader',pathToFileURL(MJS).href],['--experimental-loader='+pathToFileURL(MJS).href]];
  for(const f of forms)for(const where of ['execArgv','NODE_OPTIONS']){
    const x=step(where==='execArgv'?{node:f}:{env:{NODE_OPTIONS:f.join(' ')}});
    assert.equal(x.calls,0,f.join(' ')+' in '+where+': no re-exec');
    assert.equal(x.bound,'not applied:operator preload present; set --max-semi-space-size=8 on the node command line',f.join(' ')+' in '+where);
  }
  assert.equal(step().calls,1,'control: without a preload the re-exec is attempted');
});
test('M10 readout: zero keeps the V8 default (measured) and is the operator\'s value, not "applied"; a positive operator value is reported as given',()=>{
  const zero=step({node:['--max-semi-space-size=0'],env:{UV_THREADPOOL_SIZE:'3'}}),none=step({execve:false}),eight=step({node:['--max-semi-space-size=8']});
  assert.equal(zero.heap,none.heap,'Node 24.19.0: an explicit zero gives the default heap limit');assert.notEqual(eight.heap,none.heap);
  assert.equal(zero.calls,0,'the operator flag and pool are both given: no re-exec');
  assert.equal(zero.bound,'operator:0','the operator\'s explicit zero, reported as given (its effect, the V8 default, is documented)');
  assert.equal(step({node:['--max-semi-space-size=16'],env:{UV_THREADPOOL_SIZE:'3'}}).bound,'operator:16');
  // VERIFY-3A-03 finding 8, --import variant (Coordinator ruling): a value from NODE_OPTIONS alone is the operator's where its
  // origin is verified at exec (Linux, /proc/self/environ); elsewhere it is reported as unverifiable, never guessed.
  assert.equal(step({env:{NODE_OPTIONS:'--max-semi-space-size=16',UV_THREADPOOL_SIZE:'5'}}).bound,process.platform==='linux'?'operator:16':'not applied:original NODE_OPTIONS unverifiable; set --max-semi-space-size=8 on the node command line');
});
test('M10 readout: without the flag the reason is given: re-exec unavailable (no execve), marker set without the flag',()=>{
  assert.equal(step({execve:false}).bound,'not applied:re-exec unavailable; set --max-semi-space-size=8');
  assert.equal(step({env:{[MARKER]:'x'}}).bound,'not applied:marker set without the flag; set --max-semi-space-size=8');
});
