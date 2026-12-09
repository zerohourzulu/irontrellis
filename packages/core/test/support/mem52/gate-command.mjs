// Run only on the coordinator's matched built checkout. One real command per process.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {storeTrace} from './store-trace.mjs';
import {installObserver,caps,lines,paged} from './observer.mjs';
import {LEDGER} from '../seams-live.mjs';
import {MEMORY_PHASE} from '../../../../mcp-gateway/test/support/seams-live.mjs';

const [mode,command,caseDir,target,expectedCalls]=process.argv.slice(2);
assert.ok(['M41','M42'].includes(mode));assert.ok(['verify','snapshot','inspect'].includes(command));
const dense=mode==='M41';
let readScope, counts, pass, lists, atEnd, scopeEnds=0, commandBuffersPeak=0, scopes=0;
const emit=storeTrace();
const obs=installObserver({dense,command,budgets:dense?null:paged,emit,
  reserve:()=>readScope?.().reserve??[]});
function scoped(){
  const {borrowed,reserve,text}=readScope();
  const stores=new Set(borrowed);
  for(const b of reserve)stores.add(b.buffer);
  return [...stores].reduce((n,b)=>n+b.byteLength,text);
}
MEMORY_PHASE.scope=read=>{
  assert.equal(++scopes,1);
  readScope=read;
  return {change(){commandBuffersPeak=Math.max(commandBuffersPeak,scoped());},
    end(){scopeEnds++;emit({phase:'scope-end',stillOwnedReadBufferBytes:scoped()});}};
};
LEDGER.pass=(owner,readCounts)=>{
  assert.equal(pass,undefined);pass=owner;counts=readCounts();
  obs.boundary(owner,'pass-complete',counts,{detail:dense});
};
MEMORY_PHASE.lists=(name,physicalEntries,liveCollectionEntries)=>{
  assert.equal(name,command);assert.ok(pass);assert.equal(lists,undefined);
  const row=obs.boundary(pass,'lists-complete',counts,{gc:!dense,detail:dense});
  lists={physicalEntries,liveCollectionEntries,liveClassD:row.liveClassD,ledgerLiveClassD:row.ledgerLiveClassD,
    ...(dense?{}:{heapUsed:row.heapUsed,external:row.external,remainder:row.remainder})};
};
MEMORY_PHASE.ownerEnd=owner=>{
  assert.equal(owner,pass);atEnd=obs.boundary(owner,'before-disconnect',counts,{detail:dense});
};
try{
  const directory=path.resolve(target),historyFile=path.join(caseDir,'history.jsonl'),storage=path.join(caseDir,'records');
  const cfg=path.join(caseDir,'gateway.json'),options={historyFile,storage,...(fs.existsSync(cfg)?{configFile:cfg}:{})};
  const ops=await import('../../../../mcp-gateway/dist/operations.js');
  const inspect=await import('../../../../mcp-gateway/dist/inspect-owned.js');
  let result;
  if(command==='snapshot'){
    const attempt=await ops.attemptSnapshotCaseAwaited({...options,directory});
    if(!attempt.ok)throw attempt.error;
    result=attempt.value;
    assert.equal(result.status,'PRIVATE_SNAPSHOT_CREATED');
  }else if(command==='verify'){
    result=ops.verifySnapshot(directory);
    assert.equal(result.status,'PRIVATE_SNAPSHOT_VERIFIED');
  }else{
    result=inspect.inspectCaseWithOwnedFacts(options);
  }
  const m=result.memory;
  assert.ok(pass&&atEnd);assert.equal(scopes,1);assert.equal(scopeEnds,1);
  if(command!=='inspect')assert.ok(lists);assert.equal(m?.mode,'BOUNDED');assert.equal(m.admissions,Number(expectedCalls));
  const violations=obs.failures(), limits=caps(command,m);
  if(dense){
    assert.equal(obs.commits(pass),m.events);
    for(const k of lines.filter(k=>k!=='unclassified')){
      const high=k==='buffers'?Math.max(atEnd.peaks[k],commandBuffersPeak):atEnd.peaks[k];
      if(high!==m[k])violations['public/'+k]={observed:high,printed:m[k]};
      if(m[k]>limits[k])violations['printed-cap/'+k]={value:m[k],cap:limits[k]};
    }
    assert.equal(m.deterministicBound,Object.values(limits).reduce((a,b)=>a+b,0));
    if(m.eventCacheLineBytes>8*2**20||m.hydratedBodyBytes>8*2**20)violations.cache=m;
  }
  emit({result:{command,mode,status:result.status,files:result.files,memory:m,lists,violations}});
  if(Object.keys(violations).length)process.exitCode=1;
}finally{
  delete LEDGER.pass;for(const k of ['scope','lists','ownerEnd'])delete MEMORY_PHASE[k];obs.clear();
}
