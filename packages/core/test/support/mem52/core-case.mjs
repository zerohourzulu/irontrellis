// Standalone child. "ordinary" is a separate process so its replay cannot skew GC or opening deltas.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
// The gate children import the built Core used by the commands; Mac Core uses source.
const built=process.env.MEM52_CORE_DIST==='1';
const moduleAt=name=>import(new URL(built?'../../../dist/'+name+'.js':'../../../src/'+name+'.ts',import.meta.url));
const {OwnerMemoryLedger}=await moduleAt('owner-memory-ledger');
const {openHeldHistoryFacts}=await moduleAt('history-facts-held-owner');
const {loadBytes}=await moduleAt('store');
const {defaultReplayHooks}=await moduleAt('replay');
import {storeTrace} from './store-trace.mjs';
import {installObserver,paged,lines,caps} from './observer.mjs';

const [mode,history,oraclePath,budgetMode='paged'] = process.argv.slice(2);
assert.ok(['ordinary','replay','gc'].includes(mode));
const output = data => fs.writeSync(1,JSON.stringify(data)+'\n');
const failure = e => ({code:e.code,detail:e.detail,message:e.message});
if(mode==='ordinary'){
  const bytes=fs.readFileSync(history), result=loadBytes(bytes,defaultReplayHooks);
  const input={bytes:bytes.length,lines:bytes.reduce((n,b)=>n+(b===10),0),sha256:createHash('sha256').update(bytes).digest('hex')};
  output(result.error?{input,error:failure(result.error)}:{input,stateRecords:result.state.stateRecords.size,
    events:result.state.events.length,admissions:result.state.intentAdmissions.size,head:result.state.head});
}else{
  const budgets=budgetMode==='default'?null:paged;
  const expected=oraclePath&&oraclePath!=='-'?JSON.parse(fs.readFileSync(oraclePath)):undefined;
  const ob=installObserver({dense:mode==='replay',emit:built?storeTrace():output,budgets});
  const workParent=fs.mkdtempSync(path.join(os.tmpdir(),'mem52-'));
  const fds=[];
  const open=file=>{const fd=fs.openSync(file,'r');fds.push(fd);return {fd,size:fs.fstatSync(fd).size};};
  let facts;
  const ledger=new OwnerMemoryLedger({stage3A:true});
  const result={mode,history,budgets};
  try{
    const companions={};
    for(const [key,suffix] of [['pin','.head'],['anchors','.anchors'],['migrated','.migrated'],['witness','.witness.json']]){
      const file=history+suffix;
      if(fs.existsSync(file))companions[key]={...(key==='anchors'?open(file):{bytes:fs.readFileSync(file)}),label:file};
    }
    try {
      facts=openHeldHistoryFacts({history:open(history),companions,witness:companions.witness?'OFFLINE':false},
        {memoryLedger:ledger,workParent,storeOptions:{...budgets,tempParent:workParent}});
    }catch(e){if(!expected?.error)throw e;assert.deepEqual(failure(e),expected.error);result.error=failure(e);}
    if(facts){
      assert.equal(facts.kind,'FORMAT2');
      const memory=facts.memory();
      const end=ob.finish(ledger,memory,{gc:mode==='gc'});
      result.memory=memory;
      if(mode==='gc')result.gc={liveClassD:end.liveClassD,ledgerLiveClassD:end.ledgerLiveClassD,remainder:end.remainder,heapUsed:end.heapUsed,external:end.external};
      if(expected){
        assert.ok(!expected.error);
        assert.equal(memory.historyBytes,expected.input.bytes);assert.equal(memory.events,expected.input.lines);
        assert.equal(memory.admissions,expected.admissions);assert.equal(memory.stateRecords,expected.stateRecords);
        assert.deepEqual(JSON.parse(JSON.stringify(facts.identity().head)),expected.head);
      }
      if(mode==='replay'){
        assert.equal(ob.commits(ledger),memory.events);
        const diffs=lines.filter(k=>k!=='unclassified' && memory[k]!==end.peaks[k]);
        if(diffs.length)result.publicPeakMismatch=diffs;
        const limits=caps('pass',memory);
        assert.equal(memory.deterministicBound,Object.values(limits).reduce((a,b)=>a+b,0));
        const shadow=end.stores.filter(x=>x[3]==='shadowHashes');
        assert.equal(shadow.length,Math.ceil(memory.migratedPrefixEvents/16));
        assert.ok(shadow.every(x=>x[2]===16*32));
        const edition02=140*memory.events+176*(memory.stateRecords-memory.events)+32*memory.indexEntries+
          88*memory.plannedPositions+3*memory.largestBody+98*2**20;
        assert.equal(memory.deterministicBound-edition02,32*memory.migratedPrefixEvents);
        result.shadow={segments:shadow.length,hashes:memory.migratedPrefixEvents,edition02,delta:memory.deterministicBound-edition02};
      }
    }else assert.ok(expected?.error);
    result.commits=ob.commits(ledger);
    result.violations=ob.failures();
    if(Object.keys(result.violations).length||result.publicPeakMismatch?.length)process.exitCode=1;
  }finally{
    try{facts?.close();ledger.close();}finally{ob.clear();for(const fd of fds)fs.closeSync(fd);fs.rmSync(workParent,{recursive:true,force:true});}
    output({result});
  }
}
