// Invoke under record.py. The parent wait4 peak minus phase-opening RSS also
// upper-bounds the resident rise during this operation. The same held reader and
// packed verifier are called by the full verify command.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import path from 'node:path';
import v8 from 'node:v8';
import { registerHooks } from 'node:module';
import { LEDGER } from '../../packages/core/test/support/seams-live.mjs';
const [directory,mode='single']=process.argv.slice(2);
assert.ok(['single','join'].includes(mode));
const target=new URL('../../packages/mcp-gateway/dist/anchored-walk.js',import.meta.url).href;
const budget=64*2**20, cap=192*2**20;
let fullBuffers=0,chunkBytes=0,largestOverlap=0,bufferPeak=0,bufferSamples=0;
const functional=process.env.MEM52_CORRECTNESS_ONLY==='1';
if (!functional) LEDGER.buffers=()=> (_bytes,charged)=>{bufferSamples++;bufferPeak=Math.max(bufferPeak,charged.buffers);};
globalThis.mem52Segment={
  full(n){if(n===budget){fullBuffers++;largestOverlap=Math.max(largestOverlap,n+chunkBytes);}},
  chunk(n){chunkBytes+=n;},
};
registerHooks({load(u,c,next){
  const r=next(u,c);if(u!==target)return r;
  let s=String(r.source);
  const edit=(n,replacement)=>{assert.equal(s.split(n).length,2,n);s=s.replace(n,replacement);};
  const allocation='const bytes = dedicatedBuffer(file.size);';
  if(mode==='single')edit(allocation,allocation+'globalThis.mem52Segment.full(file.size);');
  else{
    // Only the selected segment changes representation. The small index keeps its ordinary path.
    edit(allocation,'let bytes = dedicatedBuffer(file.size===67108864?0:file.size);');
    const read='const got = streamHeldFile(file, (c) => { bytes.set(c, offset); offset += c.length; });';
    const collect=`const chunks=[];const large=file.size===67108864;
      const got=streamHeldFile(file,c=>{
        if(large){const copy=dedicatedBuffer(c.length);copy.set(c);chunks.push(copy);globalThis.mem52Segment.chunk(c.length);}
        else{bytes.set(c,offset);offset+=c.length;}
      });
      if(large){bytes=dedicatedBuffer(file.size);for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
        const done=borrowCommandBuffers([bytes,...chunks]);try{globalThis.mem52Segment.full(file.size);}finally{done();}}
    `;
    edit(read,collect);
  }
  return {...r,source:s};
}});
const {openSnapshotRoot,closeSnapshotRoot,verifyPackedFacts2}=await import('../../packages/mcp-gateway/dist/snapshot2.js');
const {withOwnedSnapshotFacts}=await import('../../packages/mcp-gateway/dist/snapshot-verification-owner.js');
const manifest=JSON.parse(fs.readFileSync(path.join(directory,'manifest.json')));
const expected=new Map(Object.entries(manifest.files).map(([n,row])=>['records/packed/'+n,row]));
const {withCommandBufferAccounting}=await import('../../packages/mcp-gateway/dist/command-buffer-accounting.js');
const result=withCommandBufferAccounting(()=>withOwnedSnapshotFacts(path.join(directory,'history.jsonl'), facts=>{
  const root=openSnapshotRoot(path.join(directory,'packed'));
  try{
    const id=facts.fullIdentity();assert.equal(id.head.hash,manifest.head);
    assert.equal(id.admissions>=1000,true);
    if (functional) {
      const result=verifyPackedFacts2(root,expected,facts,manifest.binding.slot);
      console.log(JSON.stringify({mode,fullBuffers,chunkBytes,result}));
      assert.equal(result.operations,1000);assert.equal(result.indexes,1);assert.equal(fullBuffers,1);
      assert.equal(chunkBytes,0,'packed reader retained chunks while assembling its full buffer');
      return result;
    }
    const profiler=new v8.GCProfiler();global.gc();
    assert.equal(process.platform,'linux');
    fs.writeFileSync('/proc/self/clear_refs','5'); // Reset only this process's RSS high-water mark.
    const start=process.memoryUsage();profiler.start();
    const result=verifyPackedFacts2(root,expected,facts,manifest.binding.slot);
    const end=process.memoryUsage(),profile=profiler.stop();
    const heapPeak=profile.statistics.reduce((n,e)=>Math.max(n,e.beforeGC.heapStatistics.usedHeapSize,e.afterGC.heapStatistics.usedHeapSize),Math.max(start.heapUsed,end.heapUsed));
    const phaseRssPeak=Number(/^VmHWM:\s+(\d+) kB$/m.exec(fs.readFileSync('/proc/self/status','utf8'))[1])*1024;
    const rssRise=phaseRssPeak-start.rss;
    console.log(JSON.stringify({mode,start,end,heapPeak,heapRise:heapPeak-start.heapUsed,phaseRssPeak,rssRise,bufferPeak,bufferSamples,fullBuffers,chunkBytes,largestOverlap,result}));
    assert.ok(bufferSamples>0);
    assert.equal(result.operations,1000);assert.equal(result.indexes,1);
    assert.equal(fullBuffers,1);assert.equal(chunkBytes,0,'packed reader retained chunks while assembling its full buffer');assert.equal(largestOverlap,budget);
    assert.ok(heapPeak-start.heapUsed<=cap);assert.ok(rssRise<=cap);
    return result;
  }finally{closeSnapshotRoot(root);}
},{storageBinding:manifest.binding}));
assert.equal(result.operations,1000);
