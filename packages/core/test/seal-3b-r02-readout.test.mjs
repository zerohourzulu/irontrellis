// The seal's own I/O is visible (the Coordinator's condition on the 'seal' hook operation: the sweeps' reads are kept out of
// reads/onRead, so the bytes they read and hash must be shown where a reader of the run's report can see them).
// Builder (Claude), 20 Nov 2026. Rows:
//  COUNTS   a stage-3A ledger with two APPEND files (one written in short counts) and one PAGED file: OPEN, a RETIRE and
//           CLOSE. sealCensus().sweepReadBytes equals the sum of the swept files' lengths at each phase and the sum of
//           the counts the sweeps actually read (every sweep read is cut to 999 bytes by the 'seal' hook, which tallies
//           them); writeHashedBytes equals the APPEND bytes written (PAGED pages are checked against their owner's
//           digests, not hashed by the seal). The files' own read counters stay 0: sweeps are not reads.
//  READOUT  a child process with IRONTRELLIS_REPLAY_PROGRESS=1: a stage-3A ledger's first close writes exactly one
//           irontrellis-replay-progress/1 line with phase "seal" and these counts; an option-off ledger doing the same
//           work writes nothing; without the variable the stage-3A ledger writes nothing either.
// Red on e4895bd3 (the parent of this change): the census has no sweepReadBytes or writeHashedBytes, and no seal line is
// written.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'seal-readout-'))));fs.chmodSync(d,0o700);return d;};

test('COUNTS: sweepReadBytes is the bytes the sweeps read (the swept lengths at OPEN + RETIRE + CLOSE); writeHashedBytes the APPEND bytes written; no sweep is a read',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});l.latchSealEligibility();
  let hookRead=0;
  const hooks={fault:(op,ctx)=>{if(op==='seal'){hookRead+=Math.min(999,ctx.length);return {maximumBytes:999};}if(op==='write')return {maximumBytes:50000};return undefined;}};
  const a=new WorkFile({tempParent:temp(),memoryLedger:l,...hooks});a.append(Buffer.alloc(150000,5));
  const b=new WorkFile({tempParent:temp(),memoryLedger:l,...hooks});b.append(Buffer.alloc(70000,6));
  const anchors=[];const p=new WorkFile({tempParent:temp(),memoryLedger:l,...hooks,paged:{pageBytes:4096,anchor:i=>anchors[i]}});
  for(let i=0;i<3;i++){const page=Buffer.alloc(4096,i+1);p.append(page);anchors[i]=createHash('sha256').update(page).digest();}
  const e=new WorkFile({tempParent:temp(),memoryLedger:l,...hooks});
  const swept=[];const files=()=>[a,b,p,e];
  swept.push(a.length+b.length+p.length+e.length);l.sealPoint('OPEN',files);
  b.append(Buffer.alloc(10,7));swept.push(b.length);b.retire();
  swept.push(a.length+b.length+p.length+e.length);l.sealPoint('CLOSE',files);
  const c=l.sealCensus();
  for(const f of files())f.close();l.close();
  const expected=swept.reduce((x,y)=>x+y,0);
  assert.deepEqual({phases:{...c.phases},sweepReadBytes:c.sweepReadBytes,hookRead,writeHashedBytes:c.writeHashedBytes,reads:[a.reads,b.reads,p.reads,e.reads]},
    {phases:{OPEN:1,CLOSE:1,RETIRE:1,QUERY:0},sweepReadBytes:expected,hookRead:expected,writeHashedBytes:150000+70010,reads:[0,0,0,0]});
  assert.equal(expected,(150000+70000+12288)+70010+(150000+70010+12288));
  assert.deepEqual({...l.sealOutcome()},{eligible:true,seal:'SEALED'});
});

test('READOUT: with IRONTRELLIS_REPLAY_PROGRESS=1 a stage-3A ledger writes one seal line at its first close; option-off and unset write nothing',()=>{
  const ledger=new URL('../src/owner-memory-ledger.ts',import.meta.url).href,work=new URL('../src/s1/work-file.ts',import.meta.url).href;
  const code=`import fs from 'node:fs';
const {OwnerMemoryLedger}=await import(${JSON.stringify(ledger)});const {WorkFile}=await import(${JSON.stringify(work)});
const run=(options)=>{const l=new OwnerMemoryLedger(options);const f=new WorkFile({tempParent:process.argv[1],memoryLedger:l});f.append(Buffer.alloc(5000,1));f.retire();f.append(Buffer.alloc(3,2));f.close();l.close();l.close();};
for(const [mark,options,env] of [['A',{stage3A:true},'1'],['B',{},'1'],['C',{stage3A:true},undefined]]){
  if(env===undefined)delete process.env.IRONTRELLIS_REPLAY_PROGRESS;else process.env.IRONTRELLIS_REPLAY_PROGRESS=env;
  fs.writeSync(2,'MARK '+mark+'\\n');run(options);}
`;
  const dir=temp();
  const child=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',code,dir],{encoding:'utf8',timeout:60_000,env:{...process.env,IRONTRELLIS_REPLAY_PROGRESS:'1'}});
  assert.equal(child.status,0,child.stdout+child.stderr);
  const parts={};let at;for(const line of child.stderr.split('\n').filter(Boolean)){const m=/^MARK (\w)$/.exec(line);if(m){at=m[1];parts[at]=[];continue;}parts[at].push(JSON.parse(line));}
  assert.deepEqual(parts,{A:[{schema:'irontrellis-replay-progress/1',phase:'seal',seal:'NOT_SEALED',sweeps:2,open:0,close:0,retire:2,query:0,sweptFiles:2,sweepReadBytes:5000+5003,writeHashedBytes:5003}],B:[],C:[]});
});
