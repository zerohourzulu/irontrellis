// Instrument the existing store's allowance and wrote seam inside real replay.
// Leave the commit algorithm, leaf checks, backing and file operations intact.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {createHash} from 'node:crypto';
const file=process.argv[2], src=new URL('../../../packages/core/src/',import.meta.url);
const target=new URL('s1/compact-record-store.ts',src).href;
const allowance=256;
let hooked=0;
const hook=registerHooks({load(url,c,next){
  const r=next(url,c);if(url!==target)return r;
  const mark='this.#options = options;', source=String(r.source);
  assert.equal(source.split(mark).length,2);hooked++;
  return {...r,source:source.replace(mark,'options = {...options, compactionAllowanceBytes:256, wrote:(fd,off,n)=>globalThis.mem52Wrote(this,fd,off,n)};\n    '+mark)};
}});
const {CompactRecordStore}=await import(target);
const {replayHeldWithCombinedOwner}=await import(new URL('replay-held-combined-owner.ts',src));
const {canonicalRecordText}=await import(new URL('state-records.ts',src));
hook.deregister();assert.equal(hooked,1);
const state=new Map(), growth=new Map();
function track(s) {
  if(!state.has(s))state.set(s,{settledBound:allowance,since:0,appends:0,copies:0,commits:0,compactions:0,total:0});
  return state.get(s);
}
globalThis.mem52Wrote=(s,fd,off,n)=>{
  const t=track(s),m=s.metrics();
  let limit;
  if(t.copy){
    t.copies++;t.copy.fresh=fd;
    limit=t.copy.oldLength+t.copy.live;
    assert.equal(m.workFileLength,fs.fstatSync(t.fd).size+fs.fstatSync(fd).size);
  }else{
    t.fd=fd;t.since+=n;t.appends++;limit=t.settledBound+t.since;
    assert.equal(m.workFileLength,fs.fstatSync(fd).size);
  }
  assert.ok(m.workFileLength<=limit);
  t.total+=n;assert.equal(m.workFileAppendedBytes,t.total);
  console.log(JSON.stringify({phase:t.copy?'copy':'append',commit:t.commits,off,n,length:m.workFileLength,limit,appended:t.total}));
};
const originalCommit=CompactRecordStore.prototype.commit,originalPut=CompactRecordStore.prototype.put;
CompactRecordStore.prototype.put=function(kind,key,record,...rest){
  const id=kind+'\0'+key, n=Buffer.byteLength(canonicalRecordText(record)), g=growth.get(id)??{grows:0,previous:n};
  if(n>g.previous)g.grows++;
  g.previous=n;growth.set(id,g);
  return originalPut.call(this,kind,key,record,...rest);
};
CompactRecordStore.prototype.commit=function(){
  const t=track(this),before=this.metrics();
  t.copy={oldLength:before.workFileLength,live:before.workFileLiveBytes};
  try {
    const result=originalCommit.call(this),m=this.metrics();
    t.settledBound=2*m.workFileLiveBytes+allowance;t.since=0;t.commits++;
    assert.ok(m.workFileLength<=t.settledBound);
    if(t.copy.fresh!==undefined){
      t.fd=t.copy.fresh;t.compactions++;
      assert.equal(m.workFileLength,m.workFileLiveBytes);
    }
    assert.equal(t.compactions,m.workFileCompactions);
    console.log(JSON.stringify({phase:'settled',commit:t.commits,length:m.workFileLength,live:m.workFileLiveBytes,limit:t.settledBound,compactions:t.compactions}));
    return result;
  }finally{delete t.copy;}
};
const fd=fs.openSync(file,'r');
let replay;
try{
  console.log('seed',createHash('sha256').update(fs.readFileSync(file)).digest('hex'));
  replay=replayHeldWithCombinedOwner(fd,{storeOptions:{bodyBudgetBytes:0}});
  const t=track(replay.store), maxGrowth=Math.max(...[...growth.values()].map(g=>g.grows));
  console.log(JSON.stringify({events:replay.scan.lineCount,commits:t.commits,compactions:t.compactions,
    appendSamples:t.appends,copySamples:t.copies,maxGrowthsOnOneRecord:maxGrowth,head:replay.state.head}));
  assert.equal(t.commits,replay.scan.lineCount);
  assert.ok(t.compactions>0 && maxGrowth>=3);
}finally{
  replay?.recordView?.close();fs.closeSync(fd);
  CompactRecordStore.prototype.commit=originalCommit;CompactRecordStore.prototype.put=originalPut;
  delete globalThis.mem52Wrote;
}
