// MEM-01 3B, focused re-check of slice A (VERIFY-3B-SLICE-A-01, H1 residual; Coordinator 20261120T013635Z item 1; D42: the
// named readout fields must be true), Builder, 20 Nov 2026. V8 applies some options' implications over any value given on
// the command line: with --predictable-gc-schedule alone, verify reported youngGenerationBound "applied:8" while V8's
// --print-flag-values in the command's own process image printed max-semi-space-size=4; with -heap_growing_percent=45 also
// given, oldGenerationGrowth said "operator:45" while V8 printed heap-growing-percent=30. Now, when such an option is on, both
// readouts name it and the value V8 uses. Each run below adds --print-flag-values to the command's own node options, so every
// process image of the command prints V8's values; the last image's values are compared with the readouts.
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

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION',GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-gc-override-'))));
const work=temp(),ENTRY=path.join(work,'entry.mjs');
// The entry records each process image (not a preload: a preload would stop the re-exec), then runs the ops CLI.
fs.writeFileSync(ENTRY,`import fs from 'node:fs';
if(process.env.OGO_OUT)fs.appendFileSync(process.env.OGO_OUT,JSON.stringify({pid:process.pid,execArgv:process.execArgv})+'\\n');
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('OGO_')));
/** The command with the operator's node options and --print-flag-values: its exit, images, result, and V8's values in the
 * last image (the one that ran the command). */
function run(args,{node=[],env={}}={}){
  const dir=temp(),out=path.join(dir,'images.jsonl'),stdoutFile=path.join(dir,'stdout.txt');fs.writeFileSync(out,'');
  // stdout goes to a file, not a pipe. V8 writes its flag dump through C stdio; on gate1 under load (21 Nov 2026, 7 CPU
  // burners), part of the dumps on a pipe was lost and the result started on a cut flag line ("--no-enab{"). A file keeps every
  // byte in order. The result is cut out of stdout by its text (the last "{" followed by a newline and an indented key, up to
  // the closing "}" at the start of a line), and V8's values are read from what is left.
  const fd=fs.openSync(stdoutFile,'w');let r;
  try{r=spawnSync(process.execPath,[...node,'--print-flag-values',ENTRY,...args],{encoding:'utf8',timeout:60000,maxBuffer:64*1024*1024,stdio:['ignore',fd,'pipe'],env:{...clean(),OGO_OUT:out,...env}});}
  finally{fs.closeSync(fd);}
  const stdout=fs.readFileSync(stdoutFile,'utf8'),j=stdout.lastIndexOf('{\n  "'),e=j<0?-1:stdout.indexOf('\n}',j);
  const json=j>=0&&e>=0?stdout.slice(j,e+2):undefined,lines=(json===undefined?stdout:stdout.slice(0,j)+stdout.slice(e+2)).split('\n');
  const last=name=>{let v;for(const l of lines){const m=new RegExp('^--'+name+'=(-?\\d+)$').exec(l);if(m)v=m[1];}return v;};
  const count=name=>lines.filter(l=>new RegExp('^--'+name+'=').test(l)).length;
  return {...r,stdout,images:fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l)),
    result:json===undefined?undefined:JSON.parse(json),v8:{semi:last('max-semi-space-size'),growth:last('heap-growing-percent')},
    dumps:{semi:count('max-semi-space-size'),growth:count('heap-growing-percent')}};
}
/** The number a readout names: "applied:<n>", "operator:<n>" or "...; V8 uses <n>"; undefined for a readout naming none. */
const named=readout=>(/^(?:applied|operator):(-?\d+)$/.exec(readout)??/; V8 uses (-?\d+)$/.exec(readout))?.[1];
/** D42: a readout that names a value names the one V8 uses in the command's own image. */
function assertTrue(label,r){
  assert.equal(r.status,0,label+': exit '+r.status+' '+r.stderr);assert.ok(r.result,label+': a result');
  assert.deepEqual(r.dumps,{semi:r.images.length,growth:r.images.length},label+': V8 printed both values once per process image, so the last ones are the image that ran the command');
  assert.ok(r.v8.semi!==undefined&&r.v8.growth!==undefined,label+': V8 printed its values');
  const untrue=[];
  for(const [key,readout,v8,flag] of [['youngGenerationBound',r.result.youngGenerationBound,r.v8.semi,'max-semi-space-size'],['oldGenerationGrowth',r.result.oldGenerationGrowth,r.v8.growth,'heap-growing-percent']]){
    if(named(readout)===undefined){assert.match(readout,/^not applied:/,label+': '+key+' names no value only when it says why');continue;}
    if(named(readout)!==v8)untrue.push(key+' "'+readout+'" but V8 uses '+flag+'='+v8);
  }
  assert.deepEqual(untrue,[],label+': '+untrue.join('; '));
}
const OVERRIDES=(names,v)=>'not applied:'+names+' overrides it; V8 uses '+v;
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=spawnSync(process.execPath,[OPS,'snapshot','--config',f.configFile,'--directory',snap],{encoding:'utf8',env:clean()});assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap};
}

test('H1 residual: with --predictable-gc-schedule alone, verify, inspect and snapshot report the semi-space and growth V8 uses (4 and 30), not "applied:8"',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  for(const [name,args] of [['verify',['verify','--directory',c.snap]],['inspect',['inspect','--config',c.configFile]],['snapshot',['snapshot','--config',c.configFile,'--directory',path.join(temp(),'s')]]]){
    const r=run(args,{node:['--predictable-gc-schedule']});assertTrue(name,r);
    assert.equal(r.images.length,2,name+': the CLI still restarts (for the thread pool)');
    assert.equal(r.result.youngGenerationBound,OVERRIDES('--predictable-gc-schedule',4),name);
    assert.equal(r.result.oldGenerationGrowth,OVERRIDES('--predictable-gc-schedule',30),name);
  }
});
test('H1 residual: with -heap_growing_percent=45 also given, the growth readout is V8\'s 30, not "operator:45"; on the early-return route too',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const [route,opts] of [['re-exec',{node:['--predictable-gc-schedule','-heap_growing_percent=45']}],
    ['early return',{node:['--predictable-gc-schedule','--max-semi-space-size=16','-heap_growing_percent=45'],env:{UV_THREADPOOL_SIZE:'4'}}]]){
    const r=run(args,opts);assertTrue(route,r);
    assert.equal(r.result.oldGenerationGrowth,OVERRIDES('--predictable-gc-schedule',30),route);
    assert.equal(r.result.youngGenerationBound,OVERRIDES('--predictable-gc-schedule',4),route);
  }
});
test('H1 residual: every option V8 lets override the semi-space (any spelling), with and without the operator\'s own value, reads true',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  const cases=[
    [['-predictable_gc_schedule'],OVERRIDES('--predictable-gc-schedule',4),OVERRIDES('--predictable-gc-schedule',30)],
    [['--optimize-for-size'],OVERRIDES('--optimize-for-size',1),'applied:30'],
    [['--optimize_for_size','-max_semi_space_size=16'],OVERRIDES('--optimize-for-size',1),'applied:30'],
    [['--lite-mode','--no-optimize-for-size'],OVERRIDES('--lite-mode',1),'applied:30'],
    [['--lite_mode'],OVERRIDES('--lite-mode',1),'applied:30'],
    [['--optimize-for-size','--stress-compaction'],'not applied:--optimize-for-size, --stress-compaction override it; V8 uses 1','applied:30'],
    [['--stress-compaction','--heap-growing-percent=45'],OVERRIDES('--stress-compaction',1),'operator:45'],
  ];
  const oldNode=Number(process.versions.node.split('.')[0])<24;
  for(const [node,young,growth] of cases){
    // MR-513: on Node < 24 the ops command refuses --lite-mode at start, before reading anything.
    if(oldNode&&node.some((o)=>/^--?lite[-_]mode$/.test(o))&&!node.some((o)=>/^--?no-?lite[-_]mode$/.test(o))){
      // Astra 20261210T093011Z finding 2: the start-up refusal writes nothing, not even an operator record: an isolated home is
      // byte-identical before and after (every name and every file's bytes, recursively).
      const home=temp(),state=(d)=>{const out=[];const walk=(p,rel)=>{for(const n of fs.readdirSync(p).sort()){const q=path.join(p,n),st=fs.lstatSync(q);if(st.isDirectory()){out.push(['d',rel+n]);walk(q,rel+n+'/');}else out.push(['f',rel+n,fs.readFileSync(q).toString('base64')]);}};walk(d,'');return JSON.stringify(out);};
      const before=state(home);
      const r=spawnSync(process.execPath,[...node,OPS,...args],{encoding:'utf8',timeout:120_000,env:{...process.env,HOME:home,USERPROFILE:home,IRONTRELLIS_HOME:path.join(home,'.irontrellis')}});
      assert.equal(state(home),before,node.join(' ')+': nothing written to the operator home');
      assert.equal(r.status,2,node.join(' ')+': '+r.stdout+r.stderr);const line=JSON.parse(r.stderr.trim().split('\n').pop());assert.equal(line.status,'REFUSED');assert.ok([line.code,line.reason,line.errorReason].includes('NODE_LITE_MODE_UNSUPPORTED'),JSON.stringify(line));continue;
    }
    const label=node.join(' '),r=run(args,{node});assertTrue(label,r);
    assert.equal(r.result.youngGenerationBound,young,label);assert.equal(r.result.oldGenerationGrowth,growth,label);
  }
  const early=run(args,{node:['--stress-compaction','--max-semi-space-size=16'],env:{UV_THREADPOOL_SIZE:'4'}});assertTrue('early return',early);
  assert.equal(early.images.length,1,'early return: no restart');assert.equal(early.result.youngGenerationBound,OVERRIDES('--stress-compaction',1));
});
test('H1 residual controls: negated options (the last one given wins, as in V8) leave the readouts as before, and they are true',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const node of [['--predictable-gc-schedule','--no-predictable-gc-schedule'],['--nopredictable_gc_schedule'],['--lite-mode','--no-lite-mode'],[]]){
    const label=node.join(' ')||'no option',r=run(args,{node});assertTrue(label,r);
    assert.equal(r.result.youngGenerationBound,'applied:8',label);assert.equal(r.result.oldGenerationGrowth,'applied:30',label);
  }
  const own=run(args,{node:['--no-stress-compaction','--max-semi-space-size=16','--heap-growing-percent=45']});assertTrue('operator values',own);
  assert.equal(own.result.youngGenerationBound,'operator:16');assert.equal(own.result.oldGenerationGrowth,'operator:45');
});
