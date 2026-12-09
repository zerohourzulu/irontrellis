// Frozen Stage 1 full replay with compact record/position rows and ordinary entity maps.
// The single cache-limit edit selects the same one-event budget used for H10.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {pathToFileURL} from 'node:url';
const [root,file,expected]=process.argv.slice(2);
const archive=path.resolve(root,'direct-runtime');
const cache=path.join(archive,'lane-a/foundation.js');
let hits=0;
registerHooks({load(url,ctx,next){
  const factory=path.join(archive,'integration/replay-foundation-09.js');
  if(url===pathToFileURL(factory).href){
    // This frozen tree also contains Stage 2. Select its existing ordinary-map factory,
    // as in the Stage 1 FileHistory adapter ORDINARY-FACTORY-DELTA-04.
    const source=fs.readFileSync(factory,'utf8'),anchor='import { applyEvent, createReplayState, incompleteMigration }';
    assert.equal(source.split(anchor).length,2);
    return {format:'module',source:source.replace(anchor,
      'import {createOrdinaryReplayState as createReplayState} from "../../source-copy/packages/core/dist/state.js";\nimport {applyEvent,incompleteMigration}'),shortCircuit:true};
  }
  if(url!==pathToFileURL(cache).href)return next(url,ctx);
  const source=fs.readFileSync(cache,'utf8'),anchor='while (this.cache.size >= 1024 ||';
  assert.equal(source.split(anchor).length,2);hits++;
  return {format:'module',source:source.replace(anchor,'while (this.cache.size >= 1 ||'),shortCircuit:true};
}});
const {replayWithDirectRecords}=await import(pathToFileURL(path.join(archive,'integration/replay-with-direct-records.js')));
const fd=fs.openSync(file,'r'),tempParent=fs.mkdtempSync(path.join(os.tmpdir(),'stage-one-'));
let pass;
try{
  pass=replayWithDirectRecords(fd,{plannedRoots:[],storeOptions:{bodyBudgetBytes:0,tempParent}});
  const state=pass.state, admissions=state.intentAdmissions.size;
  assert.equal(hits,1);assert.equal(admissions,Number(expected));assert.equal(pass.scan.disposition,'FORMAT2');
  assert.ok(state.intentAdmissions instanceof Map);
  const c=pass.store.metrics(), liveClassD=pass.table.allocatedBytes+c.recordRowAllocatedBytes+c.orderedIndexAllocatedBytes+c.bodiesInMemory;
  global.gc();global.gc();
  const {heapUsed,external,arrayBuffers}=process.memoryUsage();
  console.log(JSON.stringify({admissions,head:state.head,events:pass.table.length,bodyBudgetBytes:0,cacheEntryLimit:1,
    cachedEvents:pass.reader.cachedEvents,liveClassD,positionTables:pass.table.allocatedBytes,store:c,
    heapUsed,external,arrayBuffers,remainder:heapUsed+external-liveClassD}));
}finally{pass?.recordView?.close();fs.closeSync(fd);fs.rmSync(tempParent,{recursive:true,force:true});}
