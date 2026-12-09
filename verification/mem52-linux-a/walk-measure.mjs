import fs from 'node:fs';import path from 'node:path';import assert from 'node:assert/strict';import {syncBuiltinESMExports} from 'node:module';
const root=new URL('../../',import.meta.url).href;
const {inspectRecordDirectory,inspectHeldRecordDirectory,captureInspectWalkEntries,captureInspectPageTableBytes}=await import(root+'packages/mcp-gateway/dist/inspect-record-directory.js');
const {openRoot,closeHeldChecked}=await import(root+'packages/mcp-gateway/dist/anchored-walk.js');
const {InspectNamePages,TABLE_BYTES}=await import(root+'packages/mcp-gateway/dist/inspect-page.js');
const {WALK}=await import(root+'packages/mcp-gateway/test/support/seams-live.mjs');
if (process.platform!=='linux') throw Error('generate walk fixtures only on the VM');
const out=path.resolve(process.argv[3]),mode=process.argv[2],fixture=path.join(out,'fixture-'+mode);fs.mkdirSync(fixture,{mode:0o700});
const write=(p)=>fs.writeFileSync(p,'abc',{mode:0o600});
try{
if(mode==='mutation'){
 const rows=[];
 for(const forced of [false,true]){
  WALK.ancestry=forced;const folder=path.join(fixture,'gone-'+forced);fs.mkdirSync(folder,{mode:0o700});write(path.join(folder,'gone.json'));write(path.join(folder,'stay.json'));let fired=false;
  WALK.between=(stage,p)=>{if(!fired&&stage==='inspect-stat'&&p===path.join(folder,'gone.json')){fired=true;fs.unlinkSync(p);}};
  const result=inspectRecordDirectory(folder);assert(fired);assert.equal(result.recordFiles,1);assert.equal(result.recordBytes,3);rows.push({control:'disappearing-name',forcedRouteA:forced,result});delete WALK.between;
  const held=path.join(fixture,'held-'+forced),saved=held+'-original';fs.mkdirSync(held,{mode:0o700});write(path.join(held,'original.json'));fired=false;
  WALK.between=(stage,p)=>{if(!fired&&stage==='inspect-names'&&p===held){fired=true;fs.renameSync(held,saved);fs.mkdirSync(held,{mode:0o700});write(path.join(held,'replacement-a.json'));write(path.join(held,'replacement-b.json'));}};
  let answer,refusal;try{answer=inspectRecordDirectory(held);}catch(e){refusal=e.code;assert.equal(e.code,'WALK_CHANGED');}assert(fired);if(answer)assert.equal(answer.recordFiles,1);rows.push({control:'held-directory-replacement',forcedRouteA:forced,answer,refusal});delete WALK.between;
 }
 delete WALK.ancestry;fs.writeFileSync(path.join(out,'mutation-result.json'),JSON.stringify({status:'PASS_LOCAL_MUTATIONS',platform:process.platform,rows},null,2)+'\n');
}else{
 const names=Number(mode);assert([4097,100000].includes(names));fs.mkdirSync(path.join(fixture,'barriers'),{mode:0o700});fs.mkdirSync(path.join(fixture,'packed'),{mode:0o700});const barriers=path.join(fixture,'barriers','a'.repeat(64));fs.mkdirSync(barriers,{mode:0o700});for(let i=0;i<3;i++)write(path.join(barriers,'barrier-'+i+'.json'));write(path.join(fixture,'b'.repeat(64)+'.stopping.json'));for(let i=0;i<names-3;i++)write(path.join(fixture,'record-'+i+'.json'));
 const held=openRoot(fixture);assert.equal(typeof global.gc,'function');global.gc();const before=process.memoryUsage();let heapPeak=before.heapUsed,samples=0,pageVisits=0,pageTables=0,tableBytes=0,provider,firstBuffer;
 const sample=()=>{heapPeak=Math.max(heapPeak,process.memoryUsage().heapUsed);samples++;};
 const checkPage=()=>{const values=[...provider()];assert.equal(values.length,1);assert.equal(values[0].buffer.byteLength,TABLE_BYTES);if(firstBuffer)assert.equal(values[0].buffer,firstBuffer);else firstBuffer=values[0].buffer;pageTables=Math.max(pageTables,values.length);tableBytes=Math.max(tableBytes,values[0].buffer.byteLength);assert(tableBytes<=2*1024*1024);sample();};
 const originalConsume=InspectNamePages.prototype.consume;InspectNamePages.prototype.consume=function(entries,visit){return originalConsume.call(this,entries,page=>{pageVisits++;checkPage();const r=visit(page);checkPage();return r;});};
 const originalOpen=fs.opendirSync,originalStat=fs.lstatSync;fs.opendirSync=function(...args){const dir=originalOpen.apply(this,args),read=dir.readSync;dir.readSync=function(...a){const value=read.apply(this,a);sample();return value;};return dir;};fs.lstatSync=function(...args){const result=originalStat.apply(this,args);sample();return result;};syncBuiltinESMExports();
 const start=performance.now();let result;
 try{result=inspectHeldRecordDirectory(held,(p,run)=>{provider=p;checkPage();return run();});sample();}
 finally{InspectNamePages.prototype.consume=originalConsume;fs.opendirSync=originalOpen;fs.lstatSync=originalStat;syncBuiltinESMExports();closeHeldChecked(held);}
 assert.equal(result.recordFiles,names+1);assert.equal(result.recordBytes,(names+1)*3);assert.equal(captureInspectWalkEntries(result),names+4);assert.equal(captureInspectPageTableBytes(result),TABLE_BYTES);assert.equal([...provider()].length,0);
 fs.writeFileSync(path.join(out,mode+'-result.json'),JSON.stringify({status:'MEASURED_LOCAL_WALK',names,result,baselineHeap:before.heapUsed,peakHeap:heapPeak,heapRise:heapPeak-before.heapUsed,samples,pageVisits,pageTables,tableBytes,oneBackingIdentity:true,providerEmptyAfterClose:true,seconds:(performance.now()-start)/1000,measurement:'Fresh process, GC once before walk only; heapUsed sampled every directory read, stat and page boundary. Actual private memory provider checked on each emitted page. Not continuous V8 allocation tracing and not a literal LEDGER.buffers seam.'},null,2)+'\n');
}
}finally{delete WALK.between;delete WALK.ancestry;fs.rmSync(fixture,{recursive:true,force:true});}
