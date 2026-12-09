// Feed the same Core parser from all the actual bytes of the held anchor log.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
const correctnessOnly=process.env.MEM52_CORRECTNESS_ONLY==='1';
const copies=[];
if(correctnessOnly)globalThis.mem52AnchorCopy=length=>copies.push(length);
const url=new URL('../../packages/core/src/history-facts-anchor-stream.ts',import.meta.url).href;
registerHooks({load(u,ctx,next){
  const r=next(u,ctx);
  if(u!==url)return r;
  const s=String(r.source),needle='(consume,chunkBytes)=>streamBorrowedCompanion(file,consume,chunkBytes,memoryLedger)';
  assert.equal(s.split(needle).length,2);
  return {...r,source:s.replace(needle,`(consume,chunkBytes)=>{
    const bytes=dedicatedBuffer(file.size);
    return memoryLedger!.withScratch('',[bytes],()=>{
      let offset=0;
      const id=streamBorrowedCompanion(file,chunk=>{bytes.set(chunk,offset);offset+=chunk.length;},chunkBytes,memoryLedger);
      ${correctnessOnly?'globalThis.mem52AnchorCopy(offset);':''}
      for(let n=0;n<offset;n+=chunkBytes)consume(bytes.subarray(n,Math.min(n+chunkBytes,offset)));
      return id;
    },'buffers');
  }`)};
}});
if(correctnessOnly){
  await import('./m52-functional.mjs');
  assert.ok(copies.length>0 && copies.every(length=>length===67108864));
  console.log(JSON.stringify({wholeLogCopies:copies.length,bytesPerCopy:copies[0]}));
  assert.equal(copies.length,0,'the anchor parser received a full-file copy');
}else await import('./m52-core.mjs');
