// Component diagnostic. Only a real replay producing this size can qualify the history clause.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import v8 from 'node:v8';
import {CompactRecordStore} from '../../packages/core/src/s1/compact-record-store.ts';
import {OwnerMemoryLedger} from '../../packages/core/src/owner-memory-ledger.ts';
import {installObserver} from '../../packages/core/test/support/mem52/observer.mjs';
import {bodyBytes as target,makeBody} from './body-fixture.mjs';
const body=makeBody();
const parent=fs.mkdtempSync(path.join(os.tmpdir(),'m52-body-'));
const ob=installObserver(),ledger=new OwnerMemoryLedger({stage3A:true});
const store=new CompactRecordStore({tempParent:parent,memoryLedger:ledger,bodyBudgetBytes:64*2**20});
ledger.registerCounted('storeBodies',()=>store.privateBodyBuffers(),()=>store.bodyBackingVersion,'bodiesInMemory');
ledger.registerCounted('storeTables',()=>store.privateTableBuffers(),()=>store.tableBackingVersion,'tables');
try{
  global.gc();
  const profiler=new v8.GCProfiler(),start=process.memoryUsage().heapUsed;
  profiler.start();store.put('agent','mem52-body',body);
  const m=store.metrics(),view=ob.finish(ledger,m,{detail:false}),finish=process.memoryUsage().heapUsed;
  const peak=profiler.stop().statistics.reduce((n,e)=>Math.max(n,e.beforeGC.heapStatistics.usedHeapSize,e.afterGC.heapStatistics.usedHeapSize),Math.max(start,finish));
  console.log(JSON.stringify({kind:'component',target,metrics:m,peaks:view.peaks,heapAtGcOrBoundaryMax:peak}));
  assert.deepEqual(store.get('agent','mem52-body'),body);
  assert.equal(m.largestBody,target);assert.ok(m.workFileLiveBytes>=target);
  assert.equal(m.slabResidentRecordIds,0);assert.equal(m.bodiesInMemoryLiveBytes,0);assert.equal(view.peaks.bodiesInMemory,0);
  assert.ok(view.peaks.staging<=3*m.largestBody,'staging exceeds three times the largest body');
}finally{store.close();ledger.close();ob.clear();fs.rmSync(parent,{recursive:true});}
