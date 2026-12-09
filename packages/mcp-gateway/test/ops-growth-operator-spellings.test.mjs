// MEM-01 3B slice-A review High 1 (Coordinator ruling: the failed-command class), Builder's implementer, 19 Nov 2026. V8 takes
// its options with one or two leading dashes and '_' or '-' in the name, and Node hands it any option Node does not know. An
// operator who gave --heap-growing-percent (or --max-semi-space-size) in a spelling the CLI did not recognize got the CLI's
// own value appended: V8 then had the option twice, the readout said "applied:30", and with Node's
// --abort-on-contradictory-flags --exit-on-contradictory-flags the restarted process ended at startup with exit 0 and no
// output: a snapshot that "succeeded" without a result, a target or a trailer. Now every accepted spelling counts as the
// operator's on both routes (the re-exec and the early return), the CLI never adds its own, and "operator:<n>" is the
// integer V8 uses, checked against V8's own option readout (--print-flag-values).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION',GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-growth-spell-'))));
const work=temp(),ENTRY=path.join(work,'entry.mjs');
// The entry records each process image's execArgv (not a preload: a preload would stop the re-exec), then runs the ops CLI.
fs.writeFileSync(ENTRY,`import fs from 'node:fs';
if(process.env.OGS_OUT)fs.appendFileSync(process.env.OGS_OUT,JSON.stringify({pid:process.pid,execArgv:process.execArgv})+'\\n');
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('OGS_')));
function run(args,{node=[],env={}}={}){
  const out=path.join(temp(),'images.jsonl');fs.writeFileSync(out,'');
  const r=spawnSync(process.execPath,[...node,ENTRY,...args],{encoding:'utf8',timeout:60000,env:{...clean(),OGS_OUT:out,...env}});
  return {...r,images:fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l))};
}
/** V8's own value of an int flag, from its option readout. */
function v8Value(arg,name){const r=spawnSync(process.execPath,[arg,'--print-flag-values','-e','0'],{encoding:'utf8',env:clean(),maxBuffer:64*1024*1024});
  assert.equal(r.status,0,arg+': '+r.stderr);const m=new RegExp('^--'+name+'=(-?\\d+)$','m').exec(r.stdout);assert.ok(m,arg+': V8 lists '+name);return m[1];}
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=spawnSync(process.execPath,[OPS,'snapshot','--config',f.configFile,'--directory',snap],{encoding:'utf8',env:clean()});assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap};
}
const growthArgs=a=>a.filter(t=>/^--?heap[-_]growing[-_]percent/.test(t));
const semiArgs=a=>a.filter(t=>/^--?max[-_]semi[-_]space[-_]size/.test(t));
const SPELLINGS=['--heap-growing-percent=45','--heap_growing_percent=45','--heap-growing_percent=45','-heap-growing-percent=45','-heap_growing_percent=45'];

test('H1: every spelling V8 accepts is the operator\'s, on the re-exec and the early-return routes; the CLI adds none; the readout is V8\'s own value',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const spelling of SPELLINGS){
    assert.equal(v8Value(spelling,'heap-growing-percent'),'45',spelling+': V8 reads 45');
    const re=run(args,{node:[spelling]});assert.equal(re.status,0,spelling+': '+re.stderr);
    assert.equal(re.images.length,2,spelling+': the CLI restarts for the young-generation bound');
    assert.deepEqual(growthArgs(re.images[1].execArgv),[spelling],spelling+': only the operator\'s value reaches the restarted image');
    assert.equal(JSON.parse(re.stdout).oldGenerationGrowth,'operator:45',spelling+', re-exec route');
    const early=run(args,{node:['--max-semi-space-size=16',spelling],env:{UV_THREADPOOL_SIZE:'4'}});assert.equal(early.status,0,early.stderr);
    assert.equal(early.images.length,1,spelling+': semi-space and pool given, no restart');
    assert.equal(JSON.parse(early.stdout).oldGenerationGrowth,'operator:45',spelling+', early-return route');
  }
  // The same for the young-generation bound: a single-dash semi-space is the operator's, and the CLI adds no 8.
  for(const spelling of ['-max-semi-space-size=16','-max_semi_space_size=16','--max_semi-space-size=16']){
    const r=run(args,{node:[spelling]});assert.equal(r.status,0,spelling+': '+r.stderr);assert.equal(r.images.length,2,spelling+': restart for the pool');
    assert.deepEqual(semiArgs(r.images[1].execArgv),[spelling],spelling+': no --max-semi-space-size=8 is added');
    assert.equal(JSON.parse(r.stdout).youngGenerationBound,'operator:16',spelling);
  }
});
test('H1: "operator:<n>" is the integer V8 uses (empty, overflow, sign, whitespace, leading zeros), compared with V8\'s own readout, on both routes',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const text of ['','4294967326','99999999999999999999','-5','+45',' 45','007','2147483648','-2147483649','-9223372036854775809']){
    const arg='--heap-growing-percent='+text,expected=v8Value(arg,'heap-growing-percent');
    for(const [route,opts] of [['re-exec',{node:[arg]}],['early return',{node:['--max-semi-space-size=16',arg],env:{UV_THREADPOOL_SIZE:'4'}}]]){
      const r=run(args,opts);assert.equal(r.status,0,JSON.stringify(text)+': '+r.stderr);
      assert.equal(JSON.parse(r.stdout).oldGenerationGrowth,'operator:'+expected,JSON.stringify(text)+', '+route+': V8 uses '+expected);
    }
  }
});
/** A successful snapshot: exit 0, the result on stdout, the target directory and a manifest whose trailer matches its lines;
 * verify (without the operator's options) accepts it. */
function assertSnapshotPublished(label,r,directory){
  assert.equal(r.status,0,label+': '+r.stderr);assert.equal(r.signal,null);
  assert.ok(r.stdout.length>0,label+': a successful snapshot prints its result');
  assert.equal(JSON.parse(r.stdout).status,'PRIVATE_SNAPSHOT_CREATED',label);
  assert.ok(fs.existsSync(directory),label+': the target exists');
  const raw=fs.readFileSync(path.join(directory,'snapshot.jsonl'),'utf8'),lines=raw.split('\n').filter(Boolean),trailer=JSON.parse(lines.at(-1));
  assert.deepEqual(Object.keys(trailer).sort(),['files','sha256OfLines'],label+': the manifest ends with its trailer');
  assert.equal(trailer.files,lines.length-2,label+': trailer file count');
  assert.equal(trailer.sha256OfLines,createHash('sha256').update(lines.slice(0,-1).map(l=>l+'\n').join('')).digest('hex'),label+': trailer digest');
  const v=spawnSync(process.execPath,[OPS,'verify','--directory',directory],{encoding:'utf8',env:clean()});
  assert.equal(v.status,0,label+': verify '+v.stderr);assert.equal(JSON.parse(v.stdout).status,'PRIVATE_SNAPSHOT_VERIFIED',label);
}
test('H1: with --abort-on-contradictory-flags --exit-on-contradictory-flags, a snapshot given the operator\'s option in any spelling still publishes its result, target and trailer',async()=>{
  const c=await caseOnce(),STRICT=['--abort-on-contradictory-flags','--exit-on-contradictory-flags'];
  const cases=[['no operator option',[]],...SPELLINGS.map(s=>[s,[s]]),['-max-semi-space-size=16',['-max-semi-space-size=16']],['-max_semi_space_size=16 and -heap_growing_percent=45',['-max_semi_space_size=16','-heap_growing_percent=45']]];
  for(const [label,extra] of cases){
    const directory=path.join(temp(),'s'),r=run(['snapshot','--config',c.configFile,'--directory',directory],{node:[...STRICT,...extra]});
    assertSnapshotPublished(label,r,directory);
  }
});
