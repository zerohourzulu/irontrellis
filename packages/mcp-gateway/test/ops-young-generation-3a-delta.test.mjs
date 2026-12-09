// MEM-01 Stage 3A, blind delta review 3A-02 findings 7 and 8 (Medium; Coordinator RULINGS-10), Builder's coding agent.
// 7: a preload supplied through Node's startup configuration (--experimental-config-file, an --env-file carrying
// NODE_OPTIONS) or through an accepted alias (--experimental_loader) still let the ops CLI re-execute, so the operator's hook
// ran twice and stdin was read twice. Now any of them keeps the command in-process (an env file's NODE_OPTIONS preload is
// reported as the preload it carries). 8: the readout trusted an inherited
// marker ("applied:16" for an operator's 16) and re-read NODE_OPTIONS after a preload had edited it ("operator:16" while V8
// ran with its default). Now it reads the startup settings once, trusts only the CLI's own pid-bound marker, and ignores
// NODE_OPTIONS when a hook ran before it. Real ops CLI runs of snapshot (success and refusal), verify and inspect.
// 3B early commit (verification 3A-03, residual of 8): a --require preload given only through NODE_OPTIONS that rewrites
// NODE_OPTIONS for its children (here to a 16 MiB semi-space), with the operator's thread pool, was reported as "operator:16"
// while V8 kept its default. The readout now also takes the preload from Node's startup record of --require.
// 3B follow-up (verification 3A-03, finding 8, --import variant; Coordinator ruling): the same with an --import (ESM) preload,
// which leaves no record Node exposes in-process. On Linux the readout reads NODE_OPTIONS as the image was started with
// (/proc/self/environ, that entry only) and sees the preload; where that cannot be read (the Mac), a value that comes from
// NODE_OPTIONS alone is reported as unverifiable, never as a guessed "operator:16", unless the image is the CLI's own re-exec.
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
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url)),MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-yg-delta-'))));
const work=temp();
const body=`const fs=require('node:fs');process.stderr.write('HOOK-RAN\\n');if(process.env.YG_HOOK_STDIN){let n=0;try{n=fs.readFileSync(0).length;}catch{}fs.appendFileSync(process.env.YG_HOOK_STDIN,n+'\\n');}if(process.env.YG_HOOK_EDIT)process.env.NODE_OPTIONS=process.env.YG_HOOK_EDIT;`;
const CJS=path.join(work,'hook.cjs'),MJS=path.join(work,'hook.mjs'),CONFIG=path.join(work,'node-config.json'),ENVFILE=path.join(work,'hook.env');
fs.writeFileSync(CJS,body+'\n');fs.writeFileSync(MJS,"import {createRequire} from 'node:module';const require=createRequire(import.meta.url);"+body+'\n');
fs.writeFileSync(CONFIG,JSON.stringify({nodeOptions:{require:[CJS]}}));fs.writeFileSync(ENVFILE,'NODE_OPTIONS="--require '+CJS+'"\n');
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('YG_')));
const run=(args,{node=[],env={},input}={})=>spawnSync(process.execPath,[...node,OPS,...args],{encoding:'utf8',timeout:60000,env:{...clean(),...env},...(input===undefined?{}:{input})});
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=run(['snapshot','--config',f.configFile,'--directory',snap]);assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap};
}
const commands=c=>[['snapshot',()=>['snapshot','--config',c.configFile,'--directory',path.join(temp(),'s')],0],['snapshot refusal',()=>['snapshot','--config',c.configFile,'--directory',c.snap],2],['verify',()=>['verify','--directory',c.snap],0],['inspect',()=>['inspect','--config',c.configFile],0]];
const LINUX=process.platform==='linux',UNVERIFIABLE='not applied:original NODE_OPTIONS unverifiable; set --max-semi-space-size=8 on the node command line';
const PRE='not applied:operator preload present; set --max-semi-space-size=8 on the node command line',CFG='not applied:operator startup configuration present; set --max-semi-space-size=8 on the node command line';
const channels=[['--experimental-config-file',{node:['--experimental-config-file='+CONFIG]},CFG],['--env-file with NODE_OPTIONS',{node:['--env-file='+ENVFILE]},PRE],['--experimental_loader',{node:['--experimental_loader='+pathToFileURL(MJS).href]},PRE]];
for(const [label,opts,reason] of channels)
test(`delta finding 7, ${label}: the hook runs once and reads stdin once for each command; the command stays in-process with the ruled reason`,async()=>{
  const c=await caseOnce();
  for(const [name,args,status] of commands(c)){
    const record=path.join(temp(),'stdin.txt'),r=run(args(),{...opts,env:{YG_HOOK_STDIN:record},input:'abc'});
    assert.equal(r.status,status,name+': '+r.stderr);
    assert.equal(r.stderr.split('\n').filter(l=>l==='HOOK-RAN').length,1,name+': the hook ran once');
    assert.deepEqual(fs.readFileSync(record,'utf8').split('\n').filter(Boolean),['3'],name+': stdin read once');
    if(status===0)assert.equal(JSON.parse(r.stdout).youngGenerationBound,reason,name);
  }
});
test('delta finding 8: an inherited marker "1" with the operator\'s 16 is reported as the operator\'s ("operator:16", never "applied:16")',async()=>{
  const c=await caseOnce();
  for(const [name,args,status] of commands(c)){if(status!==0)continue;
    const r=run(args(),{node:['--max-semi-space-size=16'],env:{[MARKER]:'1'}});assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).youngGenerationBound,'operator:16',name);}
});
// The controls below measure what --max-semi-space-size sets: the new space's maximum. youngGen() runs a child whose
// short-lived objects survive one scavenge (a rotating ring), so new space grows to its cap, and reports the largest new-space
// size seen (and heap_size_limit, which also counts the young generation's maximum). The semi-space value the hook writes must
// differ from V8's default on every Node line we run, or "V8 kept its default" cannot be told from "the edit reached V8": a
// 16 MiB semi-space is V8 12.4's default (Node 22) but not V8 13.6's (Node 24), so these rows use 32. Each control also
// asserts that a genuine 32 changes the new space, so a Node whose default were 32 would fail loudly, not pass vacuously.
const YOUNG_PROBE="const v8=require('node:v8');const ns=()=>v8.getHeapSpaceStatistics().find(s=>s.space_name==='new_space').space_size;let newSpace=ns();const ring=new Array(400000);for(let i=0;i<8e6;i++){ring[i%400000]={i,s:'x'+i};if(i%1000===0)newSpace=Math.max(newSpace,ns());}process.stdout.write(JSON.stringify({newSpace,limit:v8.getHeapStatistics().heap_size_limit,preloads:process._preload_modules??null,options:process.env.NODE_OPTIONS??null}));";
const youngGen=(node,env={})=>{const x=spawnSync(process.execPath,[...node,'-e',YOUNG_PROBE],{encoding:'utf8',env:{...clean(),...env}});assert.equal(x.status,0,x.stderr);return JSON.parse(x.stdout);};
/** "V8 kept its default new space", measured. Two children with the same flags can see largest new-space sizes a page or so
 * apart (gate1, 22 Nov 2026, the gateway suite at 73b72583: 134,742,016 against 134,217,728, 512 KiB over the default cap),
 * while a genuine 32 MiB semi-space moves it by about 65 MiB (Node 24.19.0: 134,217,728 to 68,943,872). So the edited child
 * must sit within a quarter of the genuine change of the plain one, and the genuine change must be at least 16 MiB. The
 * heap_size_limit comparison next to each call stays exact: V8 computes it from the flags at startup. */
const keptDefault=(edited,plain,direct,label)=>{
  const gap=Math.abs(direct.newSpace-plain.newSpace);
  assert.ok(gap>=16*1024*1024,label+': a genuine 32 moves the new space by at least 16 MiB ('+plain.newSpace+' to '+direct.newSpace+')');
  assert.ok(Math.abs(edited.newSpace-plain.newSpace)<gap/4,label+': '+edited.newSpace+' against '+plain.newSpace+' (a genuine 32 gives '+direct.newSpace+')');
};
test('delta finding 8: a preload that edits NODE_OPTIONS after V8 started is not read as the operator\'s flag (V8 kept its default; measured)',async()=>{
  const c=await caseOnce(),EDIT='--max-semi-space-size=32';
  for(const [name,args,status] of commands(c)){if(status!==0)continue;
    const r=run(args(),{node:['--require',CJS],env:{YG_HOOK_EDIT:EDIT}});assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).youngGenerationBound,PRE,name);}
  const plain=youngGen([]),edited=youngGen(['--require',CJS],{YG_HOOK_EDIT:EDIT}),direct=youngGen([EDIT]);
  keptDefault(edited,plain,direct,'independent control: the edit did not change V8\'s new space');assert.equal(edited.limit,plain.limit);
  assert.notEqual(direct.newSpace,plain.newSpace,'a genuine 32 does');
});
test('verification 3A-03, residual of finding 8: a --require preload given only in NODE_OPTIONS that rewrites NODE_OPTIONS for its children is still seen (the preload reason, never "operator:32"; V8 kept its default; measured)',async()=>{
  const c=await caseOnce(),EDIT='--max-semi-space-size=32',env={NODE_OPTIONS:'--require '+CJS,YG_HOOK_EDIT:EDIT,UV_THREADPOOL_SIZE:'3'};
  for(const [name,args,status] of commands(c)){
    const r=run(args(),{env});assert.equal(r.status,status,name+': '+r.stderr);
    assert.equal(r.stderr.split('\n').filter(l=>l==='HOOK-RAN').length,1,name+': the hook ran once');
    if(status===0)assert.equal(JSON.parse(r.stdout).youngGenerationBound,PRE,name);
  }
  const edited=youngGen([],env),plain=youngGen([]),direct=youngGen([EDIT]);
  assert.equal(edited.options,EDIT,'control: the preload did rewrite NODE_OPTIONS before the main module ran');
  keptDefault(edited,plain,direct,'independent control: V8 kept its default new space');assert.equal(edited.limit,plain.limit);
  assert.notEqual(direct.newSpace,plain.newSpace,'a genuine 32 changes it');
  const genuine=run(commands(c)[2][1](),{env:{NODE_OPTIONS:EDIT,UV_THREADPOOL_SIZE:'3'}});assert.equal(genuine.status,0,genuine.stderr);
  assert.equal(JSON.parse(genuine.stdout).youngGenerationBound,LINUX?'operator:32':UNVERIFIABLE,'contrast: the same NODE_OPTIONS given by the operator is the operator\'s 32 (Linux, read at exec); elsewhere its origin is unverifiable');
});
test('verification 3A-03, finding 8, --import variant: an --import preload given only in NODE_OPTIONS that rewrites NODE_OPTIONS for its children is seen on Linux (the preload reason) and reported as unverifiable elsewhere; never "operator:32" while V8 kept its default (measured)',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),EDIT='--max-semi-space-size=32',env={NODE_OPTIONS:'--import '+pathToFileURL(MJS).href,YG_HOOK_EDIT:EDIT,UV_THREADPOOL_SIZE:'3'};
  const expected=LINUX?PRE:UNVERIFIABLE;
  for(const [name,args,status] of commands(c)){
    const r=run(args(),{env});assert.equal(r.status,status,name+': '+r.stderr);
    assert.equal(r.stderr.split('\n').filter(l=>l==='HOOK-RAN').length,1,name+': the hook ran once');
    if(status===0)assert.equal(JSON.parse(r.stdout).youngGenerationBound,expected,name);
  }
  const edited=youngGen([],env),plain=youngGen([]),direct=youngGen([EDIT]);
  assert.equal(edited.options,EDIT,'control: the preload did rewrite NODE_OPTIONS before the main module ran');
  assert.deepEqual(edited.preloads,plain.preloads,'control: Node recorded no --require preload (the 1e3e6de record does not see it)');
  keptDefault(edited,plain,direct,'independent control: V8 kept its default new space');assert.equal(edited.limit,plain.limit);
  assert.notEqual(direct.newSpace,plain.newSpace,'a genuine 32 changes it');
  // Without the operator's pool: on Linux the preload is seen (no restart, the hook runs once); elsewhere the CLI restarts
  // for the pool with the NODE_OPTIONS it read (the hook is gone from it, so it runs once) and that image has the 32.
  const r=run(commands(c)[2][1](),{env:{NODE_OPTIONS:env.NODE_OPTIONS,YG_HOOK_EDIT:EDIT}});assert.equal(r.status,0,r.stderr);
  assert.equal(r.stderr.split('\n').filter(l=>l==='HOOK-RAN').length,1,'no pool: the hook ran once');
  assert.equal(JSON.parse(r.stdout).youngGenerationBound,LINUX?PRE:'operator:32','no pool');
  // Contrasts: the operator's own NODE_OPTIONS 32 with the pool reads "operator:32" where it is verified at exec (Linux), the
  // unverifiable reason elsewhere; without the pool the CLI's own restart verifies it on every platform.
  const genuine=run(commands(c)[2][1](),{env:{NODE_OPTIONS:EDIT,UV_THREADPOOL_SIZE:'3'}});assert.equal(genuine.status,0,genuine.stderr);
  assert.equal(JSON.parse(genuine.stdout).youngGenerationBound,LINUX?'operator:32':UNVERIFIABLE,'contrast: the operator\'s NODE_OPTIONS with the pool');
  const restarted=run(commands(c)[2][1](),{env:{NODE_OPTIONS:EDIT}});assert.equal(restarted.status,0,restarted.stderr);
  assert.equal(JSON.parse(restarted.stdout).youngGenerationBound,'operator:32','contrast: the operator\'s NODE_OPTIONS without the pool (verified by the CLI\'s own restart)');
});
