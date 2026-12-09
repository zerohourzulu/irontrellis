// Bare descriptor variant for Core vectors without companion pins, including refusal before genesis.
import { fileURLToPath } from "node:url";
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import {replayHeldWithCombinedOwner,HELD_EVENT_SOURCE} from '../../../src/replay-held-combined-owner.ts';
import {finishCommandMemoryReport} from '../../../src/history-memory-report.ts';
import {installObserver,caps,paged,lines} from './observer.mjs';

export function directCase(file,{id=file,oracle}={}){
  const ob=installObserver({emit:row=>fs.writeSync(1,JSON.stringify({id,...row})+'\n')});
  const workParent=fs.mkdtempSync(path.join(os.tmpdir(),'mem52-raw-')), fd=fs.openSync(file,'r');
  const ledger=new OwnerMemoryLedger({stage3A:true});let pass;
  const result={id};
  try{
    try{
      pass=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,storeOptions:{...paged,tempParent:workParent}});
    }catch(e){if(!e.code)throw e;result.error={code:e.code,detail:e.detail,message:e.message};}
    if(pass?.state){
      const values={...pass.memoryInputs().values,commandListEntries:0};
      const sampled=ledger.classifiedAllocationSamples().bufferAndTextPeaks;
      for(const k of lines)if(k!=='unclassified')values[k]=sampled[k];
      const m=finishCommandMemoryReport('verify','BOUNDED',values);
      const end=ob.finish(ledger,m);
      result.memory=m;result.head=pass.state.head;
      assert.equal(m.events,ob.commits(ledger));
      assert.deepEqual(end.peaks,sampled);
      assert.equal(Object.values(caps('pass',m)).reduce((a,b)=>a+b),m.deterministicBound);
      if(oracle){assert.equal(m.events,oracle.input.lines);assert.equal(m.historyBytes,oracle.input.bytes);
        assert.equal(m.stateRecords,oracle.stateRecords);assert.equal(m.admissions,oracle.admissions);
        assert.deepEqual(JSON.parse(JSON.stringify(result.head)),oracle.head);}
    }
    result.disposition=pass?.scan.disposition;result.commits=ob.commits(ledger);result.violations=ob.failures();
    fs.writeSync(1,JSON.stringify({result})+'\n');
    return result;
  }finally{try{pass?.recordView?.close();ledger.close();}finally{ob.clear();fs.closeSync(fd);fs.rmSync(workParent,{recursive:true,force:true});}}
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  const [, ,file,expected]=process.argv;
  const r=directCase(file,{oracle:JSON.parse(fs.readFileSync(expected))});
  if(r.error||Object.keys(r.violations).length)process.exitCode=1;
}
