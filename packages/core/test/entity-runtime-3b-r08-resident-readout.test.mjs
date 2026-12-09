// The resident tier on the opt-in progress line (Builder (Claude), 20 Nov 2026; Coordinator condition (2) on MEM-01 3B
// commits 8-10: the gate1 timing reads the owner count at the peak beside maxRss, since the cost is owners x the arena).
// With IRONTRELLIS_REPLAY_PROGRESS=1 a stage-3A ledger that made a resident arena writes, at its first close, one
// irontrellis-replay-progress/1 line with phase "resident": owners (stage-3A owners whose arenas were live at the peak),
// peakPages (arena pages in use summed over them, at the peak), spills, spilledReads and spillCompactions since the
// previous such line, and arenaBytes (this owner's arena). Rows (each in a child process, so the process figures start
// from zero):
//  LINE      one stage-3A owner, one source-intent index of 300 rows: one resident line {owners 1, peakPages = the index's
//            peak pages, no spill}; with a six-page arena the same rows spill: spills, spilledReads > 0, peakPages <= 6.
//  OWNERS    two stage-3A owners live at once: the first close's line says owners 2 and the summed peak pages; the
//            second close's line says owners 1 (the window restarts).
//  QUIET     an option-off ledger doing the same work writes nothing; a stage-3A ledger without the variable writes
//            nothing; a stage-3A ledger that made no arena (no resident index) writes only its seal line.
// Red on 0a26a2ad (the parent): no resident line is written.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'resident-readout-'))));fs.chmodSync(d,0o700);return d;};
const u=p=>new URL(p,import.meta.url).href;
function child(body,progress=true){
  const head='const {OwnerMemoryLedger}=await import('+JSON.stringify(u('../src/owner-memory-ledger.ts'))+');const {SourceIntentIndex}=await import('+JSON.stringify(u('../src/source-intent-index.ts'))+');const seams=await import('+JSON.stringify(u('./support/seams-live.mjs'))+');const dir=process.argv[1];const noop=()=>{};\n';
  const env={...process.env};if(progress)env.IRONTRELLIS_REPLAY_PROGRESS='1';else delete env.IRONTRELLIS_REPLAY_PROGRESS;delete env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT;
  const r=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',head+body,temp()],{encoding:'utf8',timeout:60000,env});
  assert.equal(r.status,0,r.stdout+r.stderr);
  return {lines:r.stderr.split('\n').filter(Boolean).map(l=>JSON.parse(l)),stdout:r.stdout};
}
const FILL='const fill=(l)=>{const x=new SourceIntentIndex(dir,l,noop,noop,()=>l.refuse());for(let i=0;i<300;i++)x.set("key:"+i,"value-"+i+"-"+"v".repeat(60));const c=x.residentCensus();x.close();return c;};\n';
const resident=lines=>lines.filter(l=>l.phase==='resident');

test('LINE: one stage-3A owner writes one resident line at its first close: owners 1, its peak pages, no spill; with a six-page arena the rows spill and the line counts it',()=>{
  const a=child(FILL+'const l=new OwnerMemoryLedger({stage3A:true});const c=fill(l);l.close();l.close();console.log(JSON.stringify(c));');
  const c=JSON.parse(a.stdout);
  assert.deepEqual(resident(a.lines),[{schema:'irontrellis-replay-progress/1',phase:'resident',owners:1,peakPages:c.pages+c.directoryPages+c.extentPages,spills:0,spilledReads:0,spillCompactions:0,arenaBytes:32*1024*1024}]);
  assert.ok(c.pages>1,'not vacuous: '+JSON.stringify(c));
  const b=child(FILL+'seams.setLedgerSeamsForTests({residentRowBytes:6*4096});const l=new OwnerMemoryLedger({stage3A:true});const c=fill(l);l.close();console.log(JSON.stringify(c));');
  const s=resident(b.lines),cb=JSON.parse(b.stdout);
  assert.equal(s.length,1);assert.deepEqual({owners:s[0].owners,spills:s[0].spills,arenaBytes:s[0].arenaBytes},{owners:1,spills:cb.spillRuns,arenaBytes:6*4096});
  assert.ok(s[0].spills>0&&s[0].spilledReads>=cb.spilledReads&&s[0].peakPages<=7,'spilled, read back, within the arena (one extent-table page may pass it while a run is written): '+JSON.stringify(s[0]));
});

test('OWNERS: two stage-3A owners live at once: the first close says owners 2 and their summed peak pages; the next close says owners 1',()=>{
  const a=child(FILL+'const l1=new OwnerMemoryLedger({stage3A:true}),l2=new OwnerMemoryLedger({stage3A:true});const c1=fill(l1),c2=fill(l2);l1.close();l2.close();console.log(JSON.stringify([c1,c2]));');
  const [c1,c2]=JSON.parse(a.stdout),held=c=>c.pages+c.directoryPages+c.extentPages,s=resident(a.lines);
  assert.equal(s.length,2);
  assert.deepEqual(s.map(x=>({owners:x.owners,peakPages:x.peakPages})),[{owners:2,peakPages:Math.max(held(c1),held(c2))},{owners:1,peakPages:0}],JSON.stringify([s,c1,c2]));
});

test('QUIET: option-off writes nothing; without the variable nothing; a stage-3A owner without an arena writes its seal line only',()=>{
  const off=child(FILL+'const l=new OwnerMemoryLedger();fill(l);l.close();');assert.deepEqual(off.lines,[],'option-off');
  const unset=child(FILL+'const l=new OwnerMemoryLedger({stage3A:true});fill(l);l.close();',false);assert.deepEqual(unset.lines,[],'variable unset');
  const none=child('const l=new OwnerMemoryLedger({stage3A:true});l.close();');assert.deepEqual(none.lines.map(x=>x.phase),['seal'],'no arena made');
});
