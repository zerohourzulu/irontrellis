// MEM-01 Stage 3A, fix M10 public placement (Coordinator ruling, 18 Nov 2026), Builder's coding agent. The snapshot, verify and
// inspect results carry "youngGenerationBound" next to "memory" (memory/1 is unchanged): always present, one of exactly
// three forms, "applied:<n>", "operator:<value>", "not applied:<reason>" (reasons in young-generation.ts,
// YOUNG_GENERATION_NOT_APPLIED; documented in docs/OPERATIONS.md). D42: two runs of the same invocation give the same value.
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

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url)),MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-yg-m10-'))));
const work=temp(),PRELOAD=path.join(work,'preload.cjs');fs.writeFileSync(PRELOAD,'// an ordinary operator preload\n');
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'));
const run=(args,{node=[],env={}}={})=>{const r=spawnSync(process.execPath,[...node,OPS,...args],{encoding:'utf8',timeout:60000,env:{...clean(),...env}});assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout);};
const FORM=/^(?:applied:[1-9][0-9]*|operator:.+|not applied:.+)$/;
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap');run(['snapshot','--config',f.configFile,'--directory',snap]);
  return fixture={root,configFile:f.configFile,snap,location:{historyFile:f.local.historyFile,storage:f.config.storage}};
}
const commands=c=>[['snapshot',()=>['snapshot','--config',c.configFile,'--directory',path.join(temp(),'s')]],['verify',()=>['verify','--directory',c.snap]],['inspect',()=>['inspect','--config',c.configFile]]];
const cases=[['the ops CLI re-exec',{},'applied:8'],['the operator flag and pool',{node:['--max-semi-space-size=16'],env:{UV_THREADPOOL_SIZE:'4'}},'operator:16'],
  ['an explicit zero',{node:['--max-semi-space-size=0'],env:{UV_THREADPOOL_SIZE:'4'}},'operator:0'],['NODE_OPTIONS',{env:{NODE_OPTIONS:'--max-semi-space-size=4'}},'operator:4'],
  ['an operator preload',{node:['--require',PRELOAD]},'not applied:operator preload present; set --max-semi-space-size=8 on the node command line'],
  ['a marker without the flag',{env:{[MARKER]:'x'}},'not applied:marker set without the flag; set --max-semi-space-size=8']];
test('M10: snapshot, verify and inspect results always carry youngGenerationBound next to memory, in one of the three forms, with the value in effect; memory/1 has no new key',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce();
  for(const [name,args] of commands(c))for(const [label,opts,expected] of cases){
    const out=run(args(),opts),keys=Object.keys(out);
    assert.ok(keys.includes('youngGenerationBound'),name+', '+label+': present');assert.equal(keys.indexOf('youngGenerationBound'),keys.indexOf('memory')+1,name+': next to memory');
    assert.match(out.youngGenerationBound,FORM);assert.equal(out.youngGenerationBound,expected,name+', '+label);
    assert.equal(out.memory.version,'irontrellis-memory/1');assert.equal(Object.hasOwn(out.memory,'youngGenerationBound'),false,'memory/1 unchanged');
  }
});
test('M10: an in-process call (not through the ops CLI) still carries the key: "not applied:not started by the ops CLI"',async()=>{
  const c=await caseOnce(),expected='not applied:not started by the ops CLI';
  const s=attemptSnapshotCase({...c.location,directory:path.join(temp(),'in-process'),configFile:c.configFile});assert.equal(s.ok,true,String(s.error?.code));
  assert.equal(s.value.youngGenerationBound,expected);assert.equal(verifySnapshot(c.snap).youngGenerationBound,expected);
  assert.equal(inspectCaseWithOwnedFacts({...c.location,configFile:c.configFile}).youngGenerationBound,expected);
});
test('M10 / D42: the same invocation twice gives the same value (each command, two configurations)',async()=>{
  const c=await caseOnce();
  for(const [name,args] of commands(c))for(const [label,opts] of [cases[0],cases[1],cases[4]]){
    const a=run(args(),opts).youngGenerationBound,b=run(args(),opts).youngGenerationBound;assert.equal(a,b,name+', '+label);
  }
});
