// MEM-01 3B commit G30 (Coordinator ruling on RSS-GAP-02), Builder's implementer, 19 Nov 2026. On its re-exec the ops CLI also
// gives V8 --heap-growing-percent=30 (a fixed old-generation growing factor of 1.3), only on that route and only where the
// support guard knows the running V8 accepts the flag: Node refuses an unknown V8 flag with exit 9 before any script runs,
// and a re-exec cannot be taken back. The snapshot, verify and inspect results carry "oldGenerationGrowth" right after
// "youngGenerationBound", always, in the same three forms: "applied:30", "operator:<n>" (the operator's flag on the node
// command line; Node refuses it in NODE_OPTIONS) and "not applied:<reason>". Real ops CLI runs; an entry module (not a
// preload, which would stop the re-exec) records each process image and can simulate a Node whose V8 is not in the guard's
// set and an executable that refuses the flag as Node does.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase,verifySnapshot,attemptSnapshotCase} from '../dist/operations.js';
import {inspectCaseWithOwnedFacts} from '../dist/inspect-owned.js';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url)),DIST=new URL('../dist/',import.meta.url).href;
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION',GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH';
/** The verified Nodes and their V8s: 24.19.0, the pinned Node of the release (gate1 and the Mac run it), and 22.23.5 (Node 22,
 * the other CI line; gate1). If a verified Node's V8 changes, the pinned-Node test fails. */
const PINNED=Object.freeze([Object.freeze({node:'24.19.0',v8:'13.6.233.17-node.51'}),Object.freeze({node:'22.23.5',v8:'12.4.254.21-node.57'})]);
// Slice-A review High 2 (D40): support is decided by a probe of the re-exec target, not by a version set; the expected
// readout follows this Node's own answer to the same probe.
const FLAG='--heap-growing-percent=30',SUPPORTED=spawnSync(process.execPath,['--max-semi-space-size=8',FLAG,'-e','0'],{stdio:'ignore'}).status===0;
const APPLIED=SUPPORTED?'applied:30':'not applied:unsupported by this Node ('+process.version+')';
const R=Object.freeze({
 preload:'not applied:operator preload present; set --heap-growing-percent=30 on the node command line',
 config:'not applied:operator startup configuration present; set --heap-growing-percent=30 on the node command line',
 reexec:'not applied:re-exec unavailable; set --heap-growing-percent=30 on the node command line',
 marker:'not applied:marker set without the flag; set --heap-growing-percent=30 on the node command line',
 operator:'not applied:operator route does not add it (--max-semi-space-size and UV_THREADPOOL_SIZE given); set --heap-growing-percent=30 on the node command line',
 unsupported:'not applied:unsupported by this Node ('+process.version+')',
 direct:'not applied:not started by the ops CLI'});
const FORM=/^(?:applied:[1-9][0-9]*|operator:.+|not applied:.+)$/;
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-ogg-'))));
const work=temp(),PRELOAD=path.join(work,'preload.cjs'),CONFIG=path.join(work,'node-config.json'),ENTRY=path.join(work,'entry.mjs'),FAKE=path.join(work,'fake-node.sh');
fs.writeFileSync(PRELOAD,'// an ordinary operator preload\n');fs.writeFileSync(CONFIG,JSON.stringify({nodeOptions:{require:[PRELOAD]}}));
// The entry: records each process image (pid, execArgv, markers), then imports the ops CLI. OGG_FAKE_V8 replaces
// process.versions.v8 (a Node outside the guard's set); OGG_FAKE_NODE makes the re-exec target an executable that refuses the
// flag; OGG_NO_EXECVE removes process.execve; OGG_OWN_MARKER gives this image the CLI's own young-generation marker without a
// growth marker.
fs.writeFileSync(ENTRY,`import fs from 'node:fs';
if(process.env.OGG_FAKE_V8)Object.defineProperty(process,'versions',{value:Object.freeze({...process.versions,v8:process.env.OGG_FAKE_V8}),enumerable:true,configurable:true,writable:false});
if(process.env.OGG_FAKE_NODE)process.execPath=process.env.OGG_FAKE_NODE;
if(process.env.OGG_NO_EXECVE==='1')delete process.execve;
if(process.env.OGG_OWN_MARKER==='1'){process.env.${MARKER}='1:'+process.pid;delete process.env.${GROWTH_MARKER};}
if(process.env.OGG_OUT)fs.appendFileSync(process.env.OGG_OUT,JSON.stringify({pid:process.pid,execArgv:process.execArgv,yg:process.env.${MARKER}??null,growth:process.env.${GROWTH_MARKER}??null,v8:process.versions.v8})+'\\n');
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
// An executable that refuses --heap-growing-percent as Node does when its V8 lacks the flag ("bad option", exit 9), and
// otherwise runs this Node with the same arguments (same pid).
fs.writeFileSync(FAKE,`#!/bin/sh
[ -z "$OGG_FAKE_LOG" ] || echo "$*" >> "$OGG_FAKE_LOG"
for a in "$@"; do case "$a" in --heap-growing-percent=*|--heap_growing_percent=*) echo "$0: bad option: $a" >&2; exit 9;; esac; done
exec ${JSON.stringify(process.execPath)} "$@"
`,{mode:0o700});
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('OGG_')));
function run(args,{node=[],env={},entry=true}={}){
  const out=path.join(temp(),'images.jsonl');fs.writeFileSync(out,'');
  const r=spawnSync(process.execPath,[...node,entry?ENTRY:OPS,...args],{encoding:'utf8',timeout:60000,env:{...clean(),OGG_OUT:out,...env}});
  return {...r,images:fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l)),result:r.status===0?JSON.parse(r.stdout):undefined};
}
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=run(['snapshot','--config',f.configFile,'--directory',snap],{entry:false});assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap,location:{historyFile:f.local.historyFile,storage:f.config.storage}};
}
const commands=c=>[['snapshot',()=>['snapshot','--config',c.configFile,'--directory',path.join(temp(),'s')]],['verify',()=>['verify','--directory',c.snap]],['inspect',()=>['inspect','--config',c.configFile]]];
const growthFlags=a=>a.filter(t=>/^--heap[-_]growing[-_]percent/.test(t));
const keyPlacement=(name,out)=>{const keys=Object.keys(out);assert.equal(keys.indexOf('oldGenerationGrowth'),keys.indexOf('youngGenerationBound')+1,name+': right after youngGenerationBound');
  assert.match(out.oldGenerationGrowth,FORM,name);assert.equal(Object.hasOwn(out.memory,'oldGenerationGrowth'),false,name+': memory/1 unchanged');};
/** The result with its resource field and the growth readout masked (the D42 comparison). */
const masked=o=>JSON.stringify({...o,memory:{...o.memory,maxRss:0},oldGenerationGrowth:'*'});

test('G30 pinned Nodes: the verified Nodes (24.19.0, V8 13.6; 22.23.5, V8 12.4) accept the flag, so the probe applies it there',()=>{
  for(const pin of PINNED)if(process.versions.node===pin.node)assert.equal(process.versions.v8,pin.v8,'Node '+pin.node+' now carries another V8: check --heap-growing-percent on it and update this pin');
  const accepts=spawnSync(process.execPath,[FLAG,'-e','0'],{encoding:'utf8',env:clean()});
  const listed=spawnSync(process.execPath,['--v8-options'],{encoding:'utf8',env:clean(),maxBuffer:64*1024*1024});
  if(PINNED.some(pin=>pin.node===process.versions.node)){
    assert.equal(accepts.status,0,'a verified Node accepts the flag: '+accepts.stderr);assert.equal(accepts.stderr,'');
    assert.match(listed.stdout,/^ {2}--heap-growing-percent /m,'V8 lists the flag');assert.equal(SUPPORTED,true);
  }
  // Control: a flag V8 does not know ends Node with exit 9 before any script runs (the failure the probe prevents).
  const unknown=spawnSync(process.execPath,['--heap-growing-percent-unknown=30','-e','0'],{encoding:'utf8',env:clean()});
  assert.equal(unknown.status,9);assert.match(unknown.stderr,/bad option: --heap-growing-percent-unknown=30/);
});
test('G30 applied: snapshot, verify and inspect re-exec once with --heap-growing-percent=30 beside --max-semi-space-size=8 and read "applied:30"; the CLI\'s re-exec for the pool alone adds it too',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  for(const [name,args] of commands(c)){
    const r=run(args());assert.equal(r.status,0,name+': '+r.stderr);assert.equal(r.stderr,'',name+': nothing on stderr');
    assert.equal(r.images.length,2,name+': one re-exec');const [parent,child]=r.images;
    assert.equal(child.pid,parent.pid);assert.deepEqual(growthFlags(parent.execArgv),[]);
    assert.deepEqual(child.execArgv,[...parent.execArgv,'--max-semi-space-size=8',...(SUPPORTED?[FLAG]:[])],name+': the flag sits beside the semi-space flag');
    assert.equal(child.growth,(SUPPORTED?'applied':'unsupported')+':'+child.pid,name+': the CLI\'s own growth marker');
    keyPlacement(name,r.result);assert.equal(r.result.youngGenerationBound,'applied:8');assert.equal(r.result.oldGenerationGrowth,APPLIED,name);
  }
  const pool=run(['verify','--directory',c.snap],{node:['--max-semi-space-size=4']});assert.equal(pool.status,0,pool.stderr);assert.equal(pool.images.length,2,'re-exec for the pool');
  assert.deepEqual(growthFlags(pool.images[1].execArgv),SUPPORTED?[FLAG]:[]);assert.equal(pool.result.youngGenerationBound,'operator:4');assert.equal(pool.result.oldGenerationGrowth,APPLIED);
});
test('G30 operator: the operator\'s --heap-growing-percent on the node command line (either spelling) is kept as given and read "operator:<n>" on every route; the CLI adds none',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  for(const [name,args] of commands(c)){
    const r=run(args(),{node:['--heap-growing-percent=50']});assert.equal(r.status,0,name+': '+r.stderr);assert.equal(r.images.length,2);
    assert.deepEqual(growthFlags(r.images[1].execArgv),['--heap-growing-percent=50'],name+': only the operator\'s value');assert.equal(r.images[1].growth,'operator:'+r.images[1].pid);
    keyPlacement(name,r.result);assert.equal(r.result.oldGenerationGrowth,'operator:50',name);assert.equal(r.result.youngGenerationBound,'applied:8');
  }
  const args=['verify','--directory',c.snap];
  const underscore=run(args,{node:['--heap_growing_percent=45']});assert.equal(underscore.status,0,underscore.stderr);
  assert.deepEqual(growthFlags(underscore.images[1].execArgv),['--heap_growing_percent=45']);assert.equal(underscore.result.oldGenerationGrowth,'operator:45');
  const early=run(args,{node:['--max-semi-space-size=16','--heap-growing-percent=50'],env:{UV_THREADPOOL_SIZE:'4'}});assert.equal(early.status,0,early.stderr);
  assert.equal(early.images.length,1,'semi-space and pool given: no re-exec');assert.equal(early.result.oldGenerationGrowth,'operator:50');assert.equal(early.result.youngGenerationBound,'operator:16');
  const preloaded=run(args,{node:['--require',PRELOAD,'--heap-growing-percent=50']});assert.equal(preloaded.status,0,preloaded.stderr);
  assert.equal(preloaded.images.length,1,'a preload: no re-exec');assert.equal(preloaded.result.oldGenerationGrowth,'operator:50');
  // Node refuses the flag in NODE_OPTIONS before any script runs, so the operator's only place for it is the command line.
  const refused=run(args,{entry:false,env:{NODE_OPTIONS:FLAG}});assert.equal(refused.status,9);assert.match(refused.stderr,/--heap-growing-percent= is not allowed in NODE_OPTIONS/);
});
test('G30 not applied: each route without the CLI\'s re-exec reads its reason (operator route, preload, startup configuration, no execve, a marker from the environment, the CLI\'s image without its growth marker)',async()=>{
  const c=await caseOnce();
  const routes=[['operator route',{node:['--max-semi-space-size=16'],env:{UV_THREADPOOL_SIZE:'4'}},R.operator,'operator:16'],
    ['preload',{node:['--require',PRELOAD]},R.preload,'not applied:operator preload present; set --max-semi-space-size=8 on the node command line'],
    ['startup configuration',{node:['--experimental-config-file='+CONFIG]},R.config,'not applied:operator startup configuration present; set --max-semi-space-size=8 on the node command line'],
    ['no execve',{env:{OGG_NO_EXECVE:'1'}},R.reexec,'not applied:re-exec unavailable; set --max-semi-space-size=8'],
    ['a marker from the environment',{env:{[MARKER]:'x'}},R.marker,'not applied:marker set without the flag; set --max-semi-space-size=8'],
    ['own marker, no growth marker',{env:{OGG_OWN_MARKER:'1'}},R.marker,'not applied:not started by the ops CLI']];
  for(const [name,args] of commands(c))for(const [label,opts,growth,bound] of routes){
    const r=run(args(),opts);assert.equal(r.status,0,name+', '+label+': '+r.stderr);
    assert.equal(r.images.length,1,name+', '+label+': no re-exec');assert.deepEqual(growthFlags(r.images[0].execArgv),[]);
    keyPlacement(name,r.result);assert.equal(r.result.oldGenerationGrowth,growth,name+', '+label);assert.equal(r.result.youngGenerationBound,bound,name+', '+label);
  }
});
test('G30 not applied: an in-process call (not through the ops CLI) reads "not applied:not started by the ops CLI"',async()=>{
  const c=await caseOnce();
  const s=attemptSnapshotCase({...c.location,directory:path.join(temp(),'in-process'),configFile:c.configFile});assert.equal(s.ok,true,String(s.error?.code));
  assert.equal(s.value.oldGenerationGrowth,R.direct);assert.equal(verifySnapshot(c.snap).oldGenerationGrowth,R.direct);
  assert.equal(inspectCaseWithOwnedFacts({...c.location,configFile:c.configFile}).oldGenerationGrowth,R.direct);
});
test('G30 failure safety (contrast): when the re-exec target refuses the flag (same version as this Node), the probe sees it, the CLI re-execs without the flag and reads "not applied:unsupported"; a CLI that added it anyway would exit 9',{skip:process.platform==='win32'?'no process.execve and no /bin/sh on Windows':false},async()=>{
  const c=await caseOnce();
  // Control: the fake target refuses the flag exactly as Node does, and runs this Node without it.
  const refused=spawnSync(FAKE,[FLAG,'-e','0'],{encoding:'utf8',env:clean()});assert.equal(refused.status,9);assert.match(refused.stderr,/bad option: --heap-growing-percent=30/);
  const accepted=spawnSync(FAKE,['-e','process.stdout.write("ran")'],{encoding:'utf8',env:clean()});assert.equal(accepted.status,0,accepted.stderr);assert.equal(accepted.stdout,'ran');
  for(const [name,args] of commands(c)){
    const log=path.join(temp(),'fake.log'),r=run(args(),{env:{OGG_FAKE_NODE:FAKE,OGG_FAKE_LOG:log}});
    assert.equal(r.status,0,name+': the command must not fail (no exit 9): '+r.stderr);assert.equal(r.stderr,'',name);
    const calls=fs.readFileSync(log,'utf8').split('\n').filter(Boolean);
    assert.equal(calls.length,2,name+': the target ran twice: the probe, then the re-exec');
    assert.equal(calls[0],'--max-semi-space-size=8 '+FLAG+' -e 0',name+': the probe carried the flags the CLI would add');
    assert.ok(!calls[1].includes(FLAG),name+': the re-exec went without the refused flag');
    assert.equal(r.images.length,2,name+': one re-exec');const child=r.images[1];
    assert.deepEqual(growthFlags(child.execArgv),[],name+': no growth flag');assert.ok(child.execArgv.includes('--max-semi-space-size=8'),name+': the young-generation bound still applies');
    assert.equal(child.growth,'unsupported:'+child.pid);keyPlacement(name,r.result);
    assert.equal(r.result.oldGenerationGrowth,R.unsupported,name);assert.equal(r.result.youngGenerationBound,'applied:8',name);
    if(name!=='snapshot'){const plain=run(args());assert.equal(plain.status,0,plain.stderr);assert.equal(masked(r.result),masked(plain.result),name+': the rest of the result is an ordinary run\'s');}
  }
});
// Slice-A review Low 5 (gateway half): this row compared two missing values as equal on the G30 parent. Each run must now be
// a completed command (exit 0, its own result kind on stdout) carrying the key, with the value its route gives.
const completed={snapshot:o=>o.status==='PRIVATE_SNAPSHOT_CREATED',verify:o=>o.status==='PRIVATE_SNAPSHOT_VERIFIED',inspect:o=>o.profile==='irontrellis-capacity/1'&&Number.isSafeInteger(o.eventCount)};
test('G30 / D42: the same invocation twice gives the same value (each command, three routes), present and as its route gives it, on completed commands',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  const routes=[[{},APPLIED],[{node:['--heap-growing-percent=50']},'operator:50'],[{node:['--max-semi-space-size=16'],env:{UV_THREADPOOL_SIZE:'4'}},R.operator]];
  for(const [name,args] of commands(c))for(const [opts,expected] of routes){
    const label=name+' '+JSON.stringify(opts),a=run(args(),opts),b=run(args(),opts);
    for(const x of [a,b]){assert.equal(x.status,0,label+': '+x.stderr);assert.ok(x.result!==undefined&&completed[name](x.result),label+': a completed '+name+' result');
      assert.ok(Object.hasOwn(x.result,'oldGenerationGrowth'),label+': the key is present');assert.equal(x.result.oldGenerationGrowth,expected,label+': the route\'s value');}
    assert.equal(a.result.oldGenerationGrowth,b.result.oldGenerationGrowth,label);
  }
});
test('G30 the memory coverage view carries the same readout',async()=>{
  const c=await caseOnce(),probe=path.join(work,'coverage-view.mjs');
  fs.writeFileSync(probe,`import {verifySnapshot} from ${JSON.stringify(DIST+'operations.js')};import * as coverage from ${JSON.stringify(DIST+'command-memory-coverage.js')};
import {reexecWithYoungGenerationBound} from ${JSON.stringify(DIST+'young-generation.js')};
delete process.execve;reexecWithYoungGenerationBound([process.argv[0],'ops-cli','verify']);
const result=verifySnapshot(process.argv[2]);let view;try{view=coverage.captureCommandMemoryCoverage('verify',result);}catch(e){view={error:String(e.code??e.message)};}
process.stdout.write(JSON.stringify({result:result.oldGenerationGrowth,view:view.oldGenerationGrowth??view.error})+'\\n');
`);
  const r=spawnSync(process.execPath,[probe,c.snap],{encoding:'utf8',timeout:60000,env:clean()});assert.equal(r.status,0,r.stderr);
  assert.deepEqual(JSON.parse(r.stdout),{result:R.reexec,view:R.reexec});
});
