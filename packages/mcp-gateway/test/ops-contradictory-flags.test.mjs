// MEM-01 3B, Coordinator item (11), the narrow fix, Builder's implementer, 19 Nov 2026. V8's --exit-on-contradictory-flags and
// --abort-on-contradictory-flags stop a process whose flags contradict each other, including through an implication: with
// --predictable-gc-schedule (which implies a 4 MiB semi-space) the CLI's own --max-semi-space-size=8 ended the restarted
// snapshot at startup, exit 0 and no output (the silent success). Now, when the operator's flags turn either option on (any
// spelling V8 accepts; its negations count too, the last one winning), the CLI adds no V8 flag of its own, does not restart,
// and both readouts give the reason. Real ops CLI runs; the entry module (not a preload) counts the process images.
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
const REASON='not applied:the operator asked V8 to stop on contradictory flags, so IronTrellis adds none of its own';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-contradictory-'))));
const work=temp(),ENTRY=path.join(work,'entry.mjs');
fs.writeFileSync(ENTRY,`import fs from 'node:fs';
if(process.env.OCF_OUT)fs.appendFileSync(process.env.OCF_OUT,JSON.stringify({pid:process.pid,execArgv:process.execArgv})+'\\n');
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('OCF_')));
function run(args,{node=[],env={},entry=true}={}){
  const out=path.join(temp(),'images.jsonl');fs.writeFileSync(out,'');
  const r=spawnSync(process.execPath,[...node,entry?ENTRY:OPS,...args],{encoding:'utf8',timeout:60000,env:{...clean(),OCF_OUT:out,...env}});
  return {...r,images:fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l))};
}
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  return fixture={root,configFile:f.configFile};
}
/** A successful snapshot: exit 0, the result on stdout, the target and a manifest whose trailer matches its lines; verify
 * (without the operator's options) accepts it. */
function assertSnapshotPublished(label,r,directory){
  assert.equal(r.status,0,label+': exit '+r.status+' '+r.stderr);assert.equal(r.signal,null,label);
  assert.ok(r.stdout.length>0,label+': a successful snapshot prints its result');
  const result=JSON.parse(r.stdout);assert.equal(result.status,'PRIVATE_SNAPSHOT_CREATED',label);
  assert.ok(fs.existsSync(directory),label+': the target exists');
  const lines=fs.readFileSync(path.join(directory,'snapshot.jsonl'),'utf8').split('\n').filter(Boolean),trailer=JSON.parse(lines.at(-1));
  assert.deepEqual(Object.keys(trailer).sort(),['files','sha256OfLines'],label+': the manifest ends with its trailer');
  assert.equal(trailer.files,lines.length-2,label+': trailer file count');
  assert.equal(trailer.sha256OfLines,createHash('sha256').update(lines.slice(0,-1).map(l=>l+'\n').join('')).digest('hex'),label+': trailer digest');
  const v=spawnSync(process.execPath,[OPS,'verify','--directory',directory],{encoding:'utf8',env:clean()});
  assert.equal(v.status,0,label+': verify '+v.stderr);assert.equal(JSON.parse(v.stdout).status,'PRIVATE_SNAPSHOT_VERIFIED',label);
  return result;
}
const PREDICTABLE='--predictable-gc-schedule';
const CASES=[['--exit-on-contradictory-flags'],['--abort-on-contradictory-flags'],['-exit_on_contradictory_flags'],['--abort_on-contradictory-flags'],
  ['--noexit-on-contradictory-flags','--exit-on-contradictory-flags'],
  ['--exit-on-contradictory-flags',PREDICTABLE],['--abort-on-contradictory-flags',PREDICTABLE],['--abort-on-contradictory-flags','--exit-on-contradictory-flags',PREDICTABLE]];

test('(11) the measured silent success: with --predictable-gc-schedule and the operator\'s --exit/--abort-on-contradictory-flags, a snapshot publishes its result, target and trailer',async()=>{
  const c=await caseOnce();
  for(const flags of CASES.filter(f=>f.includes(PREDICTABLE))){
    const label=flags.join(' '),directory=path.join(temp(),'s'),r=run(['snapshot','--config',c.configFile,'--directory',directory],{node:flags});
    const result=assertSnapshotPublished(label,r,directory);assert.equal(result.youngGenerationBound,REASON,label);assert.equal(result.oldGenerationGrowth,REASON,label);
  }
});
test('(11) every spelling of either option: a snapshot publishes; the CLI adds no V8 flag (no restart) and both readouts say why',async()=>{
  const c=await caseOnce();
  for(const flags of CASES.filter(f=>!f.includes(PREDICTABLE))){
    const label=flags.join(' '),directory=path.join(temp(),'s'),r=run(['snapshot','--config',c.configFile,'--directory',directory],{node:flags});
    const result=assertSnapshotPublished(label,r,directory);
    assert.equal(r.images.length,1,label+': no restart, so no flag of the CLI\'s reaches V8');assert.deepEqual(r.images[0].execArgv,flags,label);
    assert.equal(result.youngGenerationBound,REASON,label);assert.equal(result.oldGenerationGrowth,REASON,label);
  }
});
test('(11) verify and inspect read the same reasons; the operator\'s own semi-space and growth values are still reported as theirs',async()=>{
  const c=await caseOnce(),snap=path.join(temp(),'s');assertSnapshotPublished('setup',run(['snapshot','--config',c.configFile,'--directory',snap],{entry:false}),snap);
  for(const [name,args] of [['verify',['verify','--directory',snap]],['inspect',['inspect','--config',c.configFile]]]){
    const r=run(args,{node:['--exit-on-contradictory-flags']});assert.equal(r.status,0,name+': '+r.stderr);assert.equal(r.images.length,1,name);
    const out=JSON.parse(r.stdout);assert.equal(out.youngGenerationBound,REASON,name);assert.equal(out.oldGenerationGrowth,REASON,name);
    const own=run(args,{node:['--exit-on-contradictory-flags','--max-semi-space-size=16','--heap-growing-percent=45']});assert.equal(own.status,0,own.stderr);
    const x=JSON.parse(own.stdout);assert.equal(x.youngGenerationBound,'operator:16',name);assert.equal(x.oldGenerationGrowth,'operator:45',name);
  }
});
test('(11) controls: a negated option (the last one given wins, as in V8) leaves the CLI\'s route as usual; Node refuses both options in NODE_OPTIONS',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  for(const flags of [['--no-exit-on-contradictory-flags'],['--exit-on-contradictory-flags','--no-exit-on-contradictory-flags'],['-no_abort_on_contradictory_flags']]){
    const directory=path.join(temp(),'s'),r=run(['snapshot','--config',c.configFile,'--directory',directory],{node:flags});
    const result=assertSnapshotPublished(flags.join(' '),r,directory);
    assert.equal(r.images.length,2,flags.join(' ')+': the CLI restarts as usual');assert.equal(result.youngGenerationBound,'applied:8');assert.notEqual(result.oldGenerationGrowth,REASON);
  }
  for(const option of ['--exit-on-contradictory-flags','--abort-on-contradictory-flags']){
    const r=run(['verify','--directory',temp()],{entry:false,env:{NODE_OPTIONS:option}});assert.equal(r.status,9,option);assert.match(r.stderr,/is not allowed in NODE_OPTIONS/);
  }
});
