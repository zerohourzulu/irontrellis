// Run one gateway command per child, on the same signed history as its Core companion probe.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import v8 from 'node:v8';
import {LEDGER} from '../../packages/core/test/support/seams-live.mjs';
const [operation,fixture,storage,snapshot,baseline]=process.argv.slice(2);
let samples=0,peak=0;
LEDGER.buffers=()=> (_bytes,charged)=>{samples++;peak=Math.max(peak,charged.buffers);};
try{
  const {snapshotCase,verifySnapshot}=await import('../../packages/mcp-gateway/dist/operations.js');
  const {inspectCaseWithOwnedFacts:inspectCase}=await import('../../packages/mcp-gateway/dist/inspect-owned.js');
  const location={historyFile:path.resolve(fixture,'history.jsonl'),storage:path.resolve(storage)};
  const p=new v8.GCProfiler();global.gc();const opening=process.memoryUsage().heapUsed;p.start();
  const result=operation==='inspect'?inspectCase(location):operation==='snapshot'?snapshotCase({...location,directory:path.resolve(snapshot)}):verifySnapshot(path.resolve(snapshot));
  const heapEnd=process.memoryUsage().heapUsed,profile=p.stop();
  const heapAtGcOrBoundaryMax=profile.statistics.reduce((n,e)=>Math.max(n,e.beforeGC.heapStatistics.usedHeapSize,e.afterGC.heapStatistics.usedHeapSize),Math.max(opening,heapEnd));
  console.log(JSON.stringify({operation,status:result.status,events:result.memory.events,memory:result.memory,samples,peak,heapAtGcOrBoundaryMax}));
  assert.ok(samples>0);assert.equal(result.memory.events,1417);
  assert.ok(peak<=30*2**20);assert.ok(result.memory.buffers<=30*2**20);
  if(baseline){
    const prior=JSON.parse(fs.readFileSync(baseline,'utf8'));
    assert.equal(operation,prior.operation);assert.ok(peak<=prior.peak);assert.ok(result.memory.buffers<=prior.memory.buffers);
  }
}finally{delete LEDGER.buffers;}
