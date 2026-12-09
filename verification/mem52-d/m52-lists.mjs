// One fresh child per actual snapshot/verify command. The measured phase includes synchronous GC.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import v8 from 'node:v8';
import {registerHooks} from 'node:module';
import {createInterface} from 'node:readline';
import {LEDGER} from '../../packages/core/test/support/seams-live.mjs';
const [operation,source,out]=process.argv.slice(2);
assert.ok(['snapshot','verify'].includes(operation));
const fixture=JSON.parse(fs.readFileSync(path.join(source,'manifest.json')));
let base,peak=0,phase,observedSamples=0,bufferPeak=0;
const profiler=new v8.GCProfiler();
LEDGER.buffers=()=> (_bytes,charged)=>{observedSamples++;bufferPeak=Math.max(bufferPeak,charged.buffers);};
globalThis.mem52ListPhase={
  start(){assert.equal(base,undefined);global.gc();base=process.memoryUsage().heapUsed;profiler.start();},
  end(files,dirs){
    const end=process.memoryUsage().heapUsed,profile=profiler.stop();
    peak=profile.statistics.reduce((n,e)=>Math.max(n,e.beforeGC.heapStatistics.usedHeapSize,e.afterGC.heapStatistics.usedHeapSize),Math.max(base,end));
    phase={files,dirs,heapStart:base,heapEnd:end,heapAtGcOrBoundaryMax:peak,heapRise:peak-base,gcEvents:profile.statistics.length};
  }
};
const target=new URL('../../packages/mcp-gateway/dist/snapshot2.js',import.meta.url).href;
registerHooks({load(u,c,next){const r=next(u,c);if(u!==target)return r;
  let s=String(r.source);
  const append=(needle,after)=>{assert.equal(s.split(needle).length,2,needle);s=s.replace(needle,needle+after);};
  if(operation==='snapshot'){
    append('export function planSnapshotFacts(storage, facts, slot, topFiles) {','globalThis.mem52ListPhase.start();');
    append('planningListPeaks.set(plan, planningPeak);','globalThis.mem52ListPhase.end(lists.files.length,lists.directories.length);');
  }else{
    append('export function verifyManifest2(root, topFiles) {','globalThis.mem52ListPhase.start();');
    assert.equal(s.split('return verified;').length,2);
    // Q discards ordinary record paths after the full walk. Use the census Q
    // froze before that release and keep the same end-of-function heap boundary.
    s=s.replace('return verified;','globalThis.mem52ListPhase.end(frozen.files,frozen.directories);return verified;');
  }
  return {...r,source:s};
}});
try{
  const {snapshotCase,verifySnapshot}=await import('../../packages/mcp-gateway/dist/operations.js');
  const actual=operation==='snapshot'?snapshotCase({historyFile:path.resolve(source,'history.jsonl'),storage:path.resolve(source,'records'),directory:path.resolve(out)}):verifySnapshot(path.resolve(out));
  const entries=actual.memory.commandListEntries;
  // Count real manifest path lines independently, outside the measured phase.
  let manifestFiles=0,manifestDirs=0;
  const stream=fs.createReadStream(path.join(out,'snapshot.jsonl'));
  for await(const line of createInterface({input:stream,crlfDelay:Infinity})){
    const entry=JSON.parse(line);
    if(typeof entry.path==='string'){if(entry.directory===true)manifestDirs++;else manifestFiles++;}
  }
  assert.equal(manifestFiles,fixture.files+2); // history and pin
  assert.equal(manifestDirs,fixture.directories);
  const listed=operation==='snapshot'?fixture.recordEntries:manifestFiles+manifestDirs;
  const bytesPerListedEntry=phase.heapRise/listed, bytesPerReportedEntry=phase.heapRise/entries;
  console.log(JSON.stringify({operation,status:actual.status,fixture,phase,manifestFiles,manifestDirs,listed,entries,bytesPerListedEntry,bytesPerReportedEntry,bufferPeak,observedSamples,memory:actual.memory}));
  assert.ok(observedSamples>0);assert.ok(phase.heapRise>=0);
  if(operation==='snapshot'){assert.equal(phase.files,fixture.files);assert.equal(phase.dirs,fixture.directories);}
  else{assert.equal(phase.files,manifestFiles);assert.equal(phase.dirs,manifestDirs+1);} // implicit records/ directory
  assert.equal(entries,listed,'commandListEntries versus independent path count');
  assert.ok(bytesPerListedEntry<=(operation==='snapshot'?256:320),'peak heap rise per listed entry');
}finally{delete LEDGER.buffers;}
