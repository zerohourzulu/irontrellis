// MEM-01 3B slice-A review High 2 (Coordinator ruling: an exec-time probe of the exact re-exec target), Builder's implementer,
// 19 Nov 2026. A version check could not tell the executable's own answer: a target that refuses --heap-growing-percent while
// reporting an accepted V8 version made the command exit 9. Now, on the re-exec route, the CLI runs the target once with the
// flags it is about to add and "-e 0" (stdio ignored, NODE_OPTIONS removed, a 2 s limit) and adds the growth flag only when
// that exits 0. Stand-in targets below all run this same Node, so they report the same version; they differ only in their
// answer to the flag.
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

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION',GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH',FLAG='--heap-growing-percent=30';
const UNSUPPORTED='not applied:unsupported by this Node ('+process.version+')',PROBE_FAILED='not applied:re-exec unavailable: the probe could not start '+process.execPath; // Coordinator item (9)
const REEXEC=PROBE_FAILED+'; set --heap-growing-percent=30 on the node command line';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-growth-probe-'))));
const work=temp(),ENTRY=path.join(work,'entry.mjs');
// The entry (not a preload, which would stop the re-exec) records each image, sets the re-exec target (OGP_TARGET), and can
// make the probe's spawn fail (OGP_SPAWN: "error" returns a spawn error, "throw" throws), touching only the probe's call.
fs.writeFileSync(ENTRY,`import fs from 'node:fs';import cp from 'node:child_process';import {syncBuiltinESMExports} from 'node:module';
if(process.env.OGP_TARGET)process.execPath=process.env.OGP_TARGET;
if(process.env.OGP_SPAWN){const original=cp.spawnSync;cp.spawnSync=function(file,args,...rest){
  if(Array.isArray(args)&&args.at(-2)==='-e'&&args.at(-1)==='0'){fs.appendFileSync(process.env.OGP_OUT,JSON.stringify({probe:args})+'\\n');
    if(process.env.OGP_SPAWN==='throw')throw Object.assign(new Error('spawnSync EAGAIN'),{code:'EAGAIN'});
    return {pid:0,output:[],stdout:null,stderr:null,status:null,signal:null,error:Object.assign(new Error('spawnSync '+file+' EACCES'),{code:'EACCES'})};}
  return original.call(this,file,args,...rest);};syncBuiltinESMExports();}
if(process.env.OGP_OUT)fs.appendFileSync(process.env.OGP_OUT,JSON.stringify({pid:process.pid,execArgv:process.execArgv})+'\\n');
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
// Stand-in targets: each logs its arguments and whether NODE_OPTIONS reached it, writes noise to both streams when run as the
// probe ("-e 0"), and, given the growth flag, accepts (runs this Node), refuses as Node does ("bad option", exit 9) or hangs.
const standIn=(name,onFlag)=>{const p=path.join(work,name);fs.writeFileSync(p,`#!/bin/sh
echo "NODE_OPTIONS=\${NODE_OPTIONS-unset} $*" >> "$OGP_LOG"
case " $*" in *" -e 0") echo PROBE-NOISE; echo PROBE-NOISE >&2;; esac
for a in "$@"; do case "$a" in --heap-growing-percent=*) ${onFlag};; esac; done
exec ${JSON.stringify(process.execPath)} "$@"
`,{mode:0o700});return p;};
const ACCEPT=standIn('accept.sh',':'),REJECT=standIn('reject.sh','echo "$0: bad option: $a" >&2; exit 9'),HANG=standIn('hang.sh','exec sleep 10');
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('OGP_')));
function run(args,{node=[],env={}}={}){
  const dir=temp(),out=path.join(dir,'images.jsonl'),log=path.join(dir,'target.log');fs.writeFileSync(out,'');fs.writeFileSync(log,'');
  const t=Date.now(),r=spawnSync(process.execPath,[...node,ENTRY,...args],{encoding:'utf8',timeout:60000,env:{...clean(),OGP_OUT:out,OGP_LOG:log,...env}});
  const rows=fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l));
  return {...r,ms:Date.now()-t,images:rows.filter(x=>x.execArgv),probes:rows.filter(x=>x.probe),calls:fs.readFileSync(log,'utf8').split('\n').filter(Boolean),result:r.status===0&&r.stdout?JSON.parse(r.stdout):undefined};
}
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=spawnSync(process.execPath,[OPS,'snapshot','--config',f.configFile,'--directory',snap],{encoding:'utf8',env:clean()});assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap};
}
const commands=c=>[['snapshot',()=>['snapshot','--config',c.configFile,'--directory',path.join(temp(),'s')]],['verify',()=>['verify','--directory',c.snap]],['inspect',()=>['inspect','--config',c.configFile]]];
const growthArgs=a=>a.filter(t=>/^--?heap[-_]growing[-_]percent/.test(t));
const POSIX={skip:process.platform==='win32'?'stand-in targets are /bin/sh scripts; Windows has no process.execve':false};
const commandFinished=(label,r)=>{assert.equal(r.status,0,label+': exit '+r.status+' '+r.stderr);assert.equal(r.signal,null);assert.equal(r.stderr,'',label+': nothing on stderr (the probe\'s output is not shown)');assert.ok(r.result,label+': a result on stdout');};

test('H2: a target that accepts the flag (same version): the probe runs once with the flags the CLI adds, then the re-exec carries the flag; "applied:30"',POSIX,async()=>{
  const c=await caseOnce();
  for(const [name,args] of commands(c)){
    const r=run(args(),{env:{OGP_TARGET:ACCEPT}});commandFinished(name,r);
    assert.equal(r.calls.length,2,name+': the target ran twice: the probe, then the re-exec');
    assert.equal(r.calls[0].replace(/^NODE_OPTIONS=\S+ /,''),'--max-semi-space-size=8 '+FLAG+' -e 0',name+': the probe carried the flags the CLI adds');
    assert.ok(r.calls[1].includes(FLAG),name+': the re-exec carries the flag');assert.deepEqual(growthArgs(r.images[1].execArgv),[FLAG]);
    assert.equal(r.result.oldGenerationGrowth,'applied:30',name);assert.equal(r.result.youngGenerationBound,'applied:8',name);
  }
});
test('H2: a target that refuses the flag while reporting the same version: the command finishes, "not applied:unsupported by this Node (<version>)"; no path exits 9',POSIX,async()=>{
  const c=await caseOnce();
  for(const [name,args] of commands(c)){
    const r=run(args(),{env:{OGP_TARGET:REJECT}});commandFinished(name,r);
    assert.equal(r.calls.length,2,name+': probe and re-exec');assert.ok(r.calls[0].endsWith(FLAG+' -e 0'));assert.ok(!r.calls[1].includes(FLAG),name+': the re-exec goes without the flag');
    assert.equal(r.images.length,2);assert.deepEqual(growthArgs(r.images[1].execArgv),[]);
    assert.equal(r.result.oldGenerationGrowth,UNSUPPORTED,name);assert.equal(r.result.youngGenerationBound,'applied:8',name);
  }
});
test('H2: the probe\'s environment has no NODE_OPTIONS, and its output never reaches the command\'s streams',POSIX,async()=>{
  const c=await caseOnce(),r=run(commands(c)[1][1](),{env:{OGP_TARGET:ACCEPT,NODE_OPTIONS:'--max-semi-space-size=4'}});commandFinished('verify',r);
  assert.equal(r.calls[0],'NODE_OPTIONS=unset '+FLAG+' -e 0','the probe ran without NODE_OPTIONS (and without a semi-space flag: the operator gave one)');
  assert.match(r.calls[1],/^NODE_OPTIONS=--max-semi-space-size=4 /,'the re-exec keeps the operator\'s NODE_OPTIONS');
  assert.doesNotMatch(r.stdout,/PROBE-NOISE/);assert.equal(r.result.oldGenerationGrowth,'applied:30');assert.equal(r.result.youngGenerationBound,'operator:4');
});
test('H2: a probe that does not finish within the limit is killed; the re-exec goes without the flag and the command finishes',POSIX,async()=>{
  const c=await caseOnce(),r=run(commands(c)[1][1](),{env:{OGP_TARGET:HANG}});commandFinished('verify',r);
  assert.ok(r.ms>=2000&&r.ms<9000,'killed after about 2 s, not 10 s: '+r.ms+' ms');
  assert.ok(!r.calls[1].includes(FLAG));assert.equal(r.result.oldGenerationGrowth,UNSUPPORTED);assert.equal(r.result.youngGenerationBound,'applied:8');
});
test('H2: a probe that cannot start the target (spawn error or a throw): no re-exec (an execve would fail the same way), both readouts "re-exec unavailable: the probe could not start <path>"',async()=>{
  const c=await caseOnce();
  for(const mode of ['error','throw']){
    const r=run(commands(c)[1][1](),{env:{OGP_SPAWN:mode}});commandFinished(mode,r);
    assert.equal(r.probes.length,1,mode+': the probe was attempted');assert.equal(r.images.length,1,mode+': no re-exec');
    assert.equal(r.result.oldGenerationGrowth,REEXEC,mode);assert.equal(r.result.youngGenerationBound,PROBE_FAILED+'; set --max-semi-space-size=8',mode);
  }
});
