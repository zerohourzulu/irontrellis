import assert from 'node:assert/strict';
import {openSync,closeSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {installReadObserver,readReport} from './mem52-read-observer.mjs';

const [file,reader,control,positionText]=process.argv.slice(2);
const bytes=readFileSync(file);
const lines=bytes.toString().trimEnd().split('\n').map(s=>JSON.parse(s));
const events=lines.map(x=>x.event);
const finalPosition=positionText===undefined?events.length-1:Number(positionText);
const observed=reader==='observed';
if(observed){
  const data=events[finalPosition].data;
  let membership={namespace:'declarations',key:data.intentId};
  if(control==='nonce'){
    const {hashCanonical}=await import('../../src/hash.ts');
    membership={namespace:'nonceRecords',key:hashCanonical([data.actorId,data.nonce],'sha256')};
  }
  const lapseKey=control==='lapse'?data.intentId:undefined;
  const consumptionKey=control==='consumption'?data.intentId:lapseKey;
  if(consumptionKey!==undefined)membership={namespace:'intentConsumptions',key:consumptionKey};
  const eventId=control==='event-id'?events[finalPosition].id:undefined;
  const coverageKey=control==='coverage'?'overrideCoverage\0'+JSON.stringify([data.path,data.coveredEventIds[0]]):undefined;
  installReadObserver({finalPosition,membership,eventId,consumptionKey,lapseKey,coverageKey,trap:control==='trap'});
}
const {replay}=await import('../../src/replay.ts');
const {replayHeldWithCombinedOwner,HELD_EVENT_SOURCE}=await import('../../src/replay-held-combined-owner.ts');
const {OwnerMemoryLedger}=await import('../../src/owner-memory-ledger.ts');
const project=state=>({status:'accepted',head:state.head,events:state.events.length,records:state.stateRecords.size,
  canonicalBytes:state.canonicalBytes,stateRoot:state.stateRoots.at(-1),projectionHead:state.genesis.projection===null?null:state.projectionHeads.at(-1)});
let result;
if(reader==='ordinary'){
  const r=replay(events);
  result=r.status==='ACCEPTED'?project(r.state):{status:'refused',position:r.position,code:r.code,reason:r.reason};
}else{
  const fd=openSync(file,'r');
  const ledger=new OwnerMemoryLedger({stage3A:true});
  let held;
  try {
    held=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,plannedRoots:[events.length-1],
      storeOptions:{bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1}});
    assert.equal(held.scan.disposition,'FORMAT2');
    result=held.withRead(()=>project(held.state));
  }catch(error){
    if(control==='trap' && error.code==='READ_UNAVAILABLE' && error.detail?.field==='mem52UnsupportedRead')
      result={status:'trap',code:error.code,detail:error.detail};
    else if(error.code==='INVALID_HISTORY' && Number.isSafeInteger(error.detail?.position)){
      const {position,code}=error.detail;
      const prefix='history rejected at position '+position+': '+code+' (';
      assert.ok(error.message.startsWith(prefix) && error.message.endsWith(')'),error.message);
      result={status:'refused',position,code,reason:error.message.slice(prefix.length,-1),wrapperCode:error.code};
    }else throw error;
  }finally{
    try{held?.recordView?.close();}finally{try{ledger.close();}finally{closeSync(fd);}}
  }
}
console.log(JSON.stringify({reader,fixtureSha256:createHash('sha256').update(bytes).digest('hex'),result,
  ...(observed?{reads:readReport()}:{})},null,2));
