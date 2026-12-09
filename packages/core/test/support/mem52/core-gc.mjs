// Core-only M42. Both cases use the command's held descriptor backing and identical budgets.
// No ordinary replay, hash pass, trace writer, or per-event ID history shares this process.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import {replayHeldWithCombinedOwner,HELD_EVENT_SOURCE} from '../../../src/replay-held-combined-owner.ts';
import {installObserver,paged} from './observer.mjs';

const [history,expectedCalls]=process.argv.slice(2);
const workParent=fs.mkdtempSync(path.join(os.tmpdir(),'mem52-gc-'));
const observer=installObserver({dense:false});
const ledger=new OwnerMemoryLedger({stage3A:true}),fd=fs.openSync(history,'r');
let pass;
try{
  pass=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,
    storeOptions:{...paged,tempParent:workParent}});
  assert.equal(pass.scan.disposition,'FORMAT2');
  const counts=pass.memoryInputs().values;
  assert.equal(counts.admissions,Number(expectedCalls));
  const measurement=observer.finish(ledger,counts,{gc:true,detail:false});
  assert.equal(measurement.charged.unclassified,0);
  console.log(JSON.stringify({history,sha256:pass.scan.digest,budgets:paged,measurement}));
}finally{
  try{pass?.recordView?.close();ledger.close();}finally{observer.clear();fs.closeSync(fd);fs.rmSync(workParent,{recursive:true,force:true});}
}
