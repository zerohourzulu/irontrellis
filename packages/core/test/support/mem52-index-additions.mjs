// One fixture per process. Observe absent-to-present additions before deletion credits.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createOrdinaryReplayState} from '../../src/state.ts';
import {installEntityRuntime,entityRuntime} from '../../src/entity-runtime.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../../src/source-intent-index.ts';
import {applyEvent} from '../../src/replay.ts';

import {admittedBudgetFacts} from '../../src/budgets.ts';
import {packedItemFacts} from '../../src/packed-item-facts.ts';
import {EVENT_TYPE_CODES} from '../../src/types.ts';
const path = process.argv[2];
const ordinary = createOrdinaryReplayState('irontrellis-event/2');
const bytes = readFileSync(path);
const events = path.endsWith('.jsonl') ? bytes.toString().trimEnd().split('\n').map(l=>JSON.parse(l).event) : JSON.parse(bytes);
const state = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'),{
  memoryLedger:new OwnerMemoryLedger({stage3A:true}),bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1
});
const runtime = entityRuntime(state);
const sourceNames = new Map([
  [runtime.foreignIndex,'foreign'],[runtime.anchorList.backing,'anchor'],[runtime.packedItemGenerations,'packedGeneration'],
  [runtime.dutySources,'dutySource'],[runtime.obligationSources,'obligationSource'],[runtime.index.counts.backing,'namespaceCount'],
  [runtime.outcomeReferences.workFileBacking(),'recordRefs']
]);
const rows = [];
let additions, origins;
const storeIds=new WeakMap();
let nextStoreId=0;
const packedReads=[];
const count=(name,n=1)=>{additions[name]=(additions[name]??0)+n;};
const put=runtime.index.putCommitted;
runtime.index.putCommitted=function(namespace,...args){
  const parts = namespace.startsWith('[') ? JSON.parse(namespace) : [namespace];
  count('logical/'+(parts[0]==='five'?'five/'+parts[1]:parts[0]));
  return put.call(this,namespace,...args);
};
const set=SourceIntentIndex.prototype.set;
SourceIntentIndex.prototype.set=function(key,value){
  if (!this.has(key)) {
    let name=sourceNames.get(this);
    if (name==='recordRefs') name+='/'+key.split('\0')[0];
    if (name==='foreign') name+='/'+key.split(':')[0];
    if (!name && runtime.evidencePositions && [...runtime.evidencePositions.workFileBackings()].includes(this)) {
      const [namespace,part]=JSON.parse(key);
      const [family,selector]=namespace.startsWith('[')?JSON.parse(namespace):[namespace,null];
      if (!storeIds.has(this)) storeIds.set(this,++nextStoreId);
      if (part!=='length') origins.push({index:storeIds.get(this),family,selector,origin:Number(value)});
      name='evidence/'+(part==='length'?'length':'position');
    }
    if (!name && this===runtime.index.pending.inventoryBacking) name='pending';
    count(name??'unidentifiedSource');
  }
  return set.call(this,key,value);
};
const facts=runtime.factRows.set;
runtime.factRows.set=function(key,row){
  if(!this.get(key)) {count('factPair');count('nestedFacts',row.entries);}
  return facts.call(this,key,row);
};
const addPeriod=runtime.selector.add;
runtime.selector.add=function(...args){
  const before=this.tree.size;
  const result=addPeriod.apply(this,args);
  count('budgetPeriod',this.tree.size-before);
  return result;
};
try {
  for (const [position,event] of events.entries()) {
    additions={}; origins=[];
    const parameters={};
    if(event.type==='TRANSACTION_OUTCOME_RECORDED')parameters.lapsedOutcome=Number(event.data.status==='NOT_DISPATCHED_AUTHORITY_LAPSED');
    if(event.type==='RECONCILIATION_OBSERVED')parameters.matched=Number(event.data.match?.result==='MATCHED' && Number.isSafeInteger(event.data.match.position));
    if(event.type==='TRANSACTION_INTENT_ADMITTED'){
      const request={...event.data.authorizationProof.request};
      if(request.amount!==undefined) request.amount=BigInt(request.amount);
      const facts=admittedBudgetFacts(ordinary,request,event.timestamp);
      parameters.budgets=facts.size;
      parameters.periods=[...facts.values()].filter(p=>p!==null).length;
      parameters.authorities=event.data.authorizationProof.controllingAuthorityIds.length;
    }
    if(event.type==='STORAGE_GENERATION_ADVANCED'){
      const ids=new Set([event.data.storageId,event.data.rebind?.previousStorageId]);
      parameters.recovered=[...ordinary.relayOpen].filter(id=>ids.has(ordinary.relays.get(id).storageId)).length;
    }
    const modelVerdict=applyEvent(ordinary,event);
    assert(modelVerdict.ok,JSON.stringify({position,modelVerdict}));
    parameters.roles=ordinary.roles.size;
    const verdict=applyEvent(state,event);
    assert(verdict.ok,JSON.stringify({position,type:event.type,verdict}));
    if(event.type==='COUNTERPARTY_REGISTERED')parameters.keys=event.data.keys.length;
    if(event.type==='REFUSALS_RATE_LIMITED')parameters.batches=event.data.batches.length;
    rows.push({position,type:event.type,parameters,additions,origins});
  }
  for(const slot of ordinary.storageSlots.keys()){
    additions={};origins=[];
    runtime.read(()=>packedItemFacts(state,slot,{finalPosition:events.length-1}));
    const first=additions.packedGeneration??0;
    const possible=new Set(events.filter(e=>e.type==='STORAGE_GENERATION_ADVANCED' && e.data.slot===slot).map(e=>e.data.generationId));
    assert(first<=possible.size);
    additions={};
    runtime.read(()=>packedItemFacts(state,slot,{finalPosition:events.length-1}));
    assert.equal(additions.packedGeneration??0,0);
    packedReads.push({slot,generations:possible.size,firstReadAdds:first,repeatReadAdds:0});
  }
} finally {SourceIntentIndex.prototype.set=set;runtime.close();}
console.log(JSON.stringify({file:path,sha256:createHash('sha256').update(bytes).digest('hex'),eventCodes:Object.fromEntries(EVENT_TYPE_CODES),rows,packedReads},null,2));
