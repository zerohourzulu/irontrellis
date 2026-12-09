// The resident line on the real ops CLI (Builder (Claude), 20 Nov 2026; Coordinator condition (2) on MEM-01 3B commits
// 8-10: the gate1 timing reads the stage-3A owners live at the peak beside maxRss). With IRONTRELLIS_REPLAY_PROGRESS=1
// each of snapshot, verify and inspect writes exactly one irontrellis-replay-progress/1 line with phase "resident" to
// stderr, after its seal line: owners 1 (one stage-3A owner per command), peakPages > 0, no spill at the default arena,
// arenaBytes 32 MiB (16 MiB before MEM-01 3C C5). Rows (a format-2 case from fixtures.mjs after one gateway call and packCase; the ops CLI from dist in
// a child process, as publication-3b-r02-seal-query):
//  RESIDENT  the line on each command, after the seal line.
//  QUIET     without the variable: no progress line at all on stderr, and stdout is the same result: the same keys, and
//            every value outside memory/1 (whose resource figures vary run to run, D42) equal.
// Red on 0a26a2ad (the parent): no resident line.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
let shared;
async function caseOnce(){
  if(shared)return shared;
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-resident-readout-'))));
  const f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();await packCase(f.configFile);try{f.owner?.close();}catch{/* closed */}
  shared={root,configFile:f.configFile};return shared;
}
function ops(args,progress){
  const env={...process.env};delete env.NODE_TEST_CONTEXT;if(progress)env.IRONTRELLIS_REPLAY_PROGRESS='1';else delete env.IRONTRELLIS_REPLAY_PROGRESS;
  const r=spawnSync(process.execPath,[OPS,...args],{encoding:'utf8',timeout:120000,env});
  assert.equal(r.status,0,r.stdout+r.stderr);
  const lines=r.stderr.split('\n').filter(Boolean).map(l=>{try{return JSON.parse(l);}catch{return {raw:l};}});
  return {result:JSON.parse(r.stdout),progress:lines.filter(l=>l.schema==='irontrellis-replay-progress/1'),stderr:r.stderr};
}
let runs=0;
function runAll(c,progress){
  const out={},snap=path.join(c.root,'snap-'+ ++runs);
  out.snapshot=ops(['snapshot','--config',c.configFile,'--directory',snap],progress);
  out.verify=ops(['verify','--directory',snap],progress);
  out.inspect=ops(['inspect','--config',c.configFile],progress);
  return out;
}
const outsideMemory=r=>{const {memory,...rest}=r;return {keys:Object.keys(r).sort(),memoryKeys:memory===undefined?null:Object.keys(memory).sort(),rest:JSON.parse(JSON.stringify(rest,(k,v)=>k==='directory'||k==='snapshotDirectory'?undefined:v))};};

test('RESIDENT: snapshot, verify and inspect each write one resident line after the seal line: owners 1, peak pages, no spill, the 32 MiB arena',async()=>{
  const c=await caseOnce(),runs=runAll(c,true);
  for(const [name,r] of Object.entries(runs)){
    const phases=r.progress.map(l=>l.phase),res=r.progress.filter(l=>l.phase==='resident');
    assert.equal(res.length,1,name+': one resident line: '+r.stderr);
    assert.equal(phases.indexOf('resident'),phases.indexOf('seal')+1,name+': right after the seal line');
    const s=res[0];
    assert.deepEqual({schema:s.schema,owners:s.owners,spills:s.spills,spilledReads:s.spilledReads,spillCompactions:s.spillCompactions,arenaBytes:s.arenaBytes,keys:Object.keys(s)},
      {schema:'irontrellis-replay-progress/1',owners:1,spills:0,spilledReads:0,spillCompactions:0,arenaBytes:32*1024*1024,keys:['schema','phase','owners','peakPages','spills','spilledReads','spillCompactions','arenaBytes']},name);
    assert.ok(Number.isSafeInteger(s.peakPages)&&s.peakPages>0,name+': peak pages '+s.peakPages);
  }
});

test('QUIET: without the variable no progress line, and stdout is the same result (same keys; every value outside memory/1 equal)',async()=>{
  const c=await caseOnce(),loud=runAll(c,true),quiet=runAll(c,false);
  for(const name of ['snapshot','verify','inspect']){
    assert.deepEqual(quiet[name].progress,[],name);
    assert.ok(!quiet[name].stderr.includes('resident'),name);
    assert.deepEqual(outsideMemory(quiet[name].result),outsideMemory(loud[name].result),name);
  }
});
